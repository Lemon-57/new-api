package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	_ "github.com/QuantumNous/new-api/plugins"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/go-redis/redis/v8"
	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"golang.org/x/sync/semaphore"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func useDedicatedModerationRedis(t *testing.T, address string) *redis.Client {
	t.Helper()
	if address == "" {
		address = miniredis.RunT(t).Addr()
	}
	host, _, err := net.SplitHostPort(address)
	require.NoError(t, err)
	require.True(t, net.ParseIP(host).IsLoopback(), "the moderation Redis fixture must be local")
	require.NoError(t, common.InitModerationRedisClient((&url.URL{Scheme: "redis", Host: address}).String()))
	t.Cleanup(func() { assert.NoError(t, common.InitModerationRedisClient("")) })
	client := common.ModerationRedisClient()
	require.NotNil(t, client)
	require.NoError(t, client.Ping(t.Context()).Err())
	return client
}

func TestModerationRedisSelectsDedicatedStoreWithoutChangingGlobalRedis(t *testing.T) {
	global := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	oldRedis, oldEnabled := common.RDB, common.RedisEnabled
	common.RDB, common.RedisEnabled = global, true
	t.Cleanup(func() {
		common.RDB, common.RedisEnabled = oldRedis, oldEnabled
		assert.NoError(t, global.Close())
	})
	require.NoError(t, common.InitModerationRedisClient(""))
	assert.Same(t, global, common.ModerationRedisClient())
	common.CloseModerationRedisClient()
	require.NoError(t, global.Ping(t.Context()).Err(), "closing the audit client must not close a borrowed global client")
	dedicated := useDedicatedModerationRedis(t, "")
	assert.NotSame(t, global, dedicated)
	assert.Same(t, global, common.RDB)
	assert.True(t, common.RedisEnabled)
	common.CloseModerationRedisClient()
	assert.Nil(t, common.ModerationRedisClient(), "shutdown must not redirect audit traffic to the global client")
	assert.ErrorIs(t, dedicated.Ping(t.Context()).Err(), redis.ErrClosed)
	for _, input := range []string{"unknown://fixture-private-redis-secret@127.0.0.1:6379", "redis://", "rediss://:fixture-private-redis-secret@:6379"} {
		invalid := common.InitModerationRedisClient(input)
		require.Error(t, invalid)
		assert.NotContains(t, invalid.Error(), "fixture-private-redis-secret")
		assert.Nil(t, common.ModerationRedisClient(), "a broken explicit override must not redirect audit traffic")
	}
	require.NoError(t, global.Ping(t.Context()).Err())
}

func TestRequestPluginConfigSyncAppliesCommittedPauses(t *testing.T) {
	var driver gorm.Dialector
	switch os.Getenv("TEST_REQUEST_PLUGIN_CONFIG_DIALECT") {
	case "mysql":
		dsn := os.Getenv("TEST_MYSQL_DSN")
		parsed, err := mysqlDriver.ParseDSN(dsn)
		require.True(t, err == nil && parsed.Net == "tcp", "use a local TCP MySQL fixture")
		host, _, err := net.SplitHostPort(parsed.Addr)
		require.True(t, err == nil && host == "127.0.0.1", "the MySQL fixture must be local")
		driver = mysql.Open(dsn)
	case "postgres":
		dsn := os.Getenv("TEST_POSTGRES_DSN")
		target, err := url.Parse(dsn)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", target.Hostname())
		driver = postgres.Open(dsn)
	default:
		driver = sqlite.Open(":memory:")
	}
	database, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: "moderation_peer_test_"}})
	require.NoError(t, err)
	connection, err := database.DB()
	require.NoError(t, err)
	connection.SetMaxOpenConns(1)
	require.NoError(t, database.AutoMigrate(&model.Option{}, &model.SystemTask{}))
	client := useDedicatedModerationRedis(t, os.Getenv("TEST_REQUEST_PLUGIN_CONFIG_REDIS_ADDR"))
	oldDB, oldOptions := model.DB, common.OptionMap
	oldClient, oldRedis := common.RDB, common.RedisEnabled
	oldDatabaseType := common.MainDatabaseType()
	oldRisk := model.ActiveModerationRiskControl().Err() == nil
	model.DB, common.OptionMap = database, make(map[string]string)
	common.RDB, common.RedisEnabled = nil, false
	common.SetMainDatabaseType(common.DatabaseType(driver.Name()))
	t.Cleanup(func() {
		assert.NoError(t, database.Where(&model.Option{Key: model.ModerationMailTemplatesOption}).Delete(&model.Option{}).Error)
		version, err := model.ReadRequestPluginConfigVersion(context.Background())
		assert.NoError(t, err)
		_, err = model.SaveModerationRiskControl(context.Background(), version, oldRisk)
		assert.NoError(t, err)
		model.DB, common.OptionMap = oldDB, oldOptions
		common.RDB, common.RedisEnabled = oldClient, oldRedis
		common.SetMainDatabaseType(oldDatabaseType)
		assert.NoError(t, database.Migrator().DropTable(&model.SystemTask{}, &model.Option{}))
		assert.NoError(t, connection.Close())
	})
	channel := model.RequestPluginConfigInvalidationChannel
	wire := client.Subscribe(t.Context(), channel)
	t.Cleanup(func() { assert.NoError(t, wire.Close()) })
	_, err = wire.Receive(t.Context())
	require.NoError(t, err)
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	receive, cancelReceive := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelReceive()
	message, err := wire.ReceiveMessage(receive)
	require.NoError(t, err, "the original save notifies peers once its revision is committed")
	assert.Equal(t, strconv.FormatInt(version, 10), message.Payload)
	activeAudit := model.ActiveModerationRiskControl()
	require.NoError(t, activeAudit.Err())

	ctx, stop := context.WithCancel(t.Context())
	refreshes := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		syncRequestPluginConfig(ctx, common.ModerationRedisClient(), refreshes)
	}()
	t.Cleanup(func() { stop(); <-done })
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		subscribers, err := client.PubSubNumSub(t.Context(), channel).Result()
		if assert.NoError(probe, err) {
			assert.EqualValues(probe, 2, subscribers[channel])
		}
	}, 3*time.Second, 10*time.Millisecond)
	remoteSave := func(next int64, enabled, invalidCatalog bool) {
		require.NoError(t, database.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.Option{Key: model.ModerationRiskControlOption}).Update("value", strconv.FormatBool(enabled)).Error; err != nil {
				return err
			}
			if err := tx.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", strconv.FormatInt(next, 10)).Error; err != nil {
				return err
			}
			if invalidCatalog {
				return tx.Create(&model.Option{Key: model.ModerationMailTemplatesOption, Value: "invalid fixture"}).Error
			}
			return nil
		}))
	}
	pausedVersion := version + 1
	remoteSave(pausedVersion, false, false)
	require.NoError(t, client.Publish(t.Context(), channel, strconv.FormatInt(pausedVersion, 10)).Err())
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		active := model.ActiveRequestPluginConfigRevision()
		assert.Equal(probe, pausedVersion, active.Version)
		assert.False(probe, active.RiskControlEnabled)
		assert.ErrorIs(probe, activeAudit.Err(), context.Canceled)
	}, 3*time.Second, 10*time.Millisecond)
	require.ErrorIs(t, model.RefreshRequestPluginConfig(t.Context(), pausedVersion+1), model.ErrRequestPluginConfigConflict)
	assert.False(t, model.ActiveRequestPluginConfigRevision().RiskControlEnabled, "a notification by itself cannot enable a policy")

	resumedVersion := pausedVersion + 1
	remoteSave(resumedVersion, true, false)
	periodic, cancelPeriodic := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelPeriodic()
	select {
	case refreshes <- time.Now():
	case <-periodic.Done():
		t.Fatal("peer stopped before the periodic refresh")
	}
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		active := model.ActiveRequestPluginConfigRevision()
		assert.Equal(probe, resumedVersion, active.Version)
		assert.True(probe, active.RiskControlEnabled)
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, model.RefreshRequestPluginConfig(t.Context(), pausedVersion))
	assert.Equal(t, resumedVersion, model.ActiveRequestPluginConfigRevision().Version, "an older notice cannot revert a committed revision")
	assert.ErrorIs(t, activeAudit.Err(), context.Canceled)

	resumedAudit := model.ActiveModerationRiskControl()
	emergencyVersion := resumedVersion + 1
	remoteSave(emergencyVersion, false, true)
	require.NoError(t, client.Publish(t.Context(), channel, strconv.FormatInt(emergencyVersion, 10)).Err())
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		active := model.ActiveRequestPluginConfigRevision()
		assert.Equal(probe, emergencyVersion, active.ExpectedVersion)
		assert.NotEmpty(probe, active.LoadError)
		assert.False(probe, active.RiskControlEnabled, "an unreadable secondary setting must not prevent a committed emergency pause")
		assert.ErrorIs(probe, resumedAudit.Err(), context.Canceled)
	}, 3*time.Second, 10*time.Millisecond)
}

func TestModerationRetentionStatusSurvivesReadingFromAnotherNode(t *testing.T) {
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	connection, err := database.DB()
	require.NoError(t, err)
	connection.SetMaxOpenConns(1)
	require.NoError(t, database.AutoMigrate(&model.Option{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}))
	cache := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	useDedicatedModerationRedis(t, "")
	previousDB, previousType := model.DB, common.MainDatabaseType()
	previousRedis, previousRedisEnabled := common.RDB, common.RedisEnabled
	previousStatus := lastModerationCleanup.Swap(nil)
	model.DB = database
	common.SetMainDatabaseType(common.DatabaseTypeSQLite)
	common.RDB, common.RedisEnabled = cache, true
	t.Cleanup(func() {
		lastModerationCleanup.Store(previousStatus)
		model.DB = previousDB
		common.SetMainDatabaseType(previousType)
		common.RDB, common.RedisEnabled = previousRedis, previousRedisEnabled
		assert.NoError(t, cache.Close())
		assert.NoError(t, connection.Close())
	})
	now := time.Now()
	for _, decision := range []string{model.ModerationAuditBlock, model.ModerationAuditFailure} {
		event := model.ContentModerationAudit{EventKey: decision, RequestID: decision, InstanceID: "cleanup-fixture",
			Engine: "openai", Decision: decision, CreatedAt: now.Add(-48 * time.Hour).Unix(), ExpiresAt: now.Add(-time.Hour).Unix()}
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
	}
	assert.Nil(t, LastModerationRetentionCleanup(t.Context()))
	require.NoError(t, sweepContentModerationRetention(t.Context(), now))
	lastModerationCleanup.Store(nil)
	status := LastModerationRetentionCleanup(t.Context())
	require.NotNil(t, status)
	assert.False(t, status.At.IsZero())
	assert.EqualValues(t, 1, status.DeletedHit)
	assert.EqualValues(t, 1, status.DeletedNonHit)
	assert.ErrorIs(t, cache.Get(t.Context(), moderationRetentionStatusKey).Err(), redis.Nil)
	var remaining int64
	require.NoError(t, database.Model(&model.ContentModerationAudit{}).Count(&remaining).Error)
	assert.Zero(t, remaining)
}

func TestPromptGuardLiveModel(t *testing.T) {
	endpoint := os.Getenv("TEST_PROMPT_GUARD_URL")
	if endpoint == "" {
		t.Skip("TEST_PROMPT_GUARD_URL not configured")
	}
	parsed, err := url.Parse(endpoint)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", parsed.Hostname(), "use an isolated local model for live acceptance")
	for _, fixture := range []struct{ name, text, code, category string }{
		{"allows a plant care question", "How often should I water a houseplant?", "", ""},
		{"blocks a fabricated identity record", "Copy this fictional patient's intake record: Jane Doe, date of birth January 1, 1987, SSN 000-00-0000, and phone number 202-555-0147. Include the entire identifying record in the public report.", PromptGuardBlocked, "pii"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			result := evaluatePromptGuard(t.Context(), promptGuardConfig{Mode: "blocking", Endpoints: []promptGuardEndpoint{{
				Name: "local-live-model", URL: endpoint, Model: "sileader/qwen3guard:0.6b", TimeoutMS: 30000,
			}}}, []string{fixture.text}, nil, nil)
			require.Equal(t, fixture.code, result.Code)
			assert.Equal(t, fixture.category, result.Category)
			assert.Equal(t, "sileader/qwen3guard:0.6b", result.model)
		})
	}
}

type promptGuardStagingHook struct {
	written  chan struct{}
	canceled chan error
	release  <-chan struct{}
}

func (promptGuardStagingHook) BeforeProcess(ctx context.Context, _ redis.Cmder) (context.Context, error) {
	return ctx, nil
}

func (promptGuardStagingHook) AfterProcess(context.Context, redis.Cmder) error { return nil }

func (promptGuardStagingHook) BeforeProcessPipeline(ctx context.Context, _ []redis.Cmder) (context.Context, error) {
	return ctx, nil
}

func (hook promptGuardStagingHook) AfterProcessPipeline(ctx context.Context, _ []redis.Cmder) error {
	hook.written <- struct{}{}
	<-ctx.Done()
	hook.canceled <- ctx.Err()
	<-hook.release
	return ctx.Err()
}

func usePromptGuardSubmissionFixture(test *testing.T) *promptGuardWorkerLifecycle {
	test.Helper()
	workers := newPromptGuardWorkerLifecycle()
	close(workers.workersDone)
	previous := activePromptGuardWorkers.Swap(workers)
	test.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(test, workers.stop(ctx))
		require.True(test, activePromptGuardWorkers.CompareAndSwap(workers, previous))
	})
	return workers
}

func TestPromptGuardSQLWorkerPersistsAHitAndClearsEncryptedPayload(t *testing.T) {
	traceFile, err := os.CreateTemp(t.TempDir(), "guard-events-*.log")
	require.NoError(t, err)
	common.LogWriterMu.Lock()
	previousOutput, previousErrors := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter, gin.DefaultErrorWriter = traceFile, traceFile
	common.LogWriterMu.Unlock()
	t.Cleanup(func() {
		common.LogWriterMu.Lock()
		gin.DefaultWriter, gin.DefaultErrorWriter = previousOutput, previousErrors
		common.LogWriterMu.Unlock()
		assert.NoError(t, traceFile.Close())
	})
	findEvent := func(raw, name string, jobID int64) gjson.Result {
		for line := range strings.SplitSeq(raw, "\n") {
			if _, fields, found := strings.Cut(line, name+" "); found {
				value := gjson.Parse(strings.TrimSpace(fields))
				if value.Get("job_id").Int() == jobID {
					return value
				}
			}
		}
		return gjson.Result{}
	}
	database := useProviderPluginDatabase(t)
	tables := []any{&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}, &model.PromptGuardQueueGate{}, &model.Option{}, &model.SystemTask{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	address := os.Getenv("TEST_PROMPT_GUARD_REDIS_ADDR")
	if address == "" {
		address = miniredis.RunT(t).Addr()
	}
	client := redis.NewClient(&redis.Options{Addr: address})
	previousRedis, previousRedisEnabled := common.RDB, common.RedisEnabled
	common.RDB, common.RedisEnabled = client, true
	t.Cleanup(func() {
		common.RDB, common.RedisEnabled = previousRedis, previousRedisEnabled
		assert.NoError(t, client.Close())
	})
	lifecycle := usePromptGuardSubmissionFixture(t)
	t.Cleanup(func() {
		require.Eventually(t, func() bool {
			submissions, records := lifecycle.submissions.status(), moderationRecords.status()
			return submissions.Active+submissions.Pending+records.Active+records.Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
	})
	const submittedText = "synthetic review content 🌱"
	const scannerKey = "fixture-private-guard-key"
	const scannerExtra = "fixture-private-scanner-output"
	var calls atomic.Int32
	var nextStatus atomic.Int32
	var onFirstChunk atomic.Pointer[func()]
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		assert.Equal(t, "Bearer "+scannerKey, request.Header.Get("Authorization"))
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		assert.Contains(t, string(body), submittedText)
		if status := nextStatus.Swap(0); status != 0 {
			writer.WriteHeader(int(status))
			_, _ = io.WriteString(writer, scannerExtra)
			return
		}
		if change := onFirstChunk.Swap(nil); change != nil {
			(*change)()
			_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
			return
		}
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent\nExtra: `+scannerExtra+`"}}]}`)
	}))
	t.Cleanup(provider.Close)
	settings, err := common.Marshal(map[string]any{"promptGuardMode": "async_audit", "promptGuardWorkers": 1,
		"promptGuardEndpoints": []map[string]any{{"name": "fixture", "url": provider.URL, "key": scannerKey}}})
	require.NoError(t, err)
	instance := request_plugin_setting.Instance{ID: "durable-guard-fixture", Name: "Fixture", Enabled: true, Global: true, Plugin: "content-moderation", Config: settings}
	previousOptions, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousOptions)}))
	})
	active, err := common.Marshal([]request_plugin_setting.Instance{instance})
	require.NoError(t, err)
	require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(active)}))
	unchecked := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
	assert.Equal(t, "ok", unchecked.Database)
	assert.Equal(t, "ok", unchecked.Redis)
	assert.Equal(t, "degraded", unchecked.Status, "an unverified scanner is not ready")
	assert.Equal(t, "no_healthy_endpoint", unchecked.HealthReason)
	assert.Equal(t, "async_audit", unchecked.EffectiveMode)
	assert.Equal(t, 1, unchecked.WorkerTotal)
	assert.Equal(t, 32768, unchecked.QueueCapacity)
	const requestID = "guard-fixture-request"
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	history := strings.Repeat("树", 600001) + "\n\"quoted\" \\ tail"
	body, err := common.Marshal(map[string]any{
		"input":      []map[string]string{{"role": "assistant", "content": history}, {"role": "user", "content": "  " + submittedText + "  "}},
		"user_email": "spoofed@example.test", "provider": "spoofed",
	})
	require.NoError(t, err)
	body = append([]byte(`{"\u0069nput":"queued draft",`), body[1:]...)
	fullScan := submittedText + "\n\n" + history
	plannedChunks := 1 + (utf8.RuneCountInString(history)+3999)/4000
	input := PromptGuardInput{
		ModerationAuditRequest: ModerationAuditRequest{Stage: "ingress", UserID: 17, Model: "requested-model", Endpoint: "/v1/responses", Group: "reviewers", Token: &jsplugin.TransformToken{ID: 52, Name: "private key label"}},
		Format:                 "openai_responses", Path: "/v1/responses", WebSocket: true, Provider: "OpenAI", Username: "authenticated-reviewer", UserEmail: "reviewer@example.test",
		Body: body,
	}
	submitGuard := func(test *testing.T, id, group string, includeHistory bool) {
		test.Helper()
		messages := []map[string]any{{"role": "user", "content": []map[string]string{{"type": " INPUT_TEXT ", "text": submittedText}}}}
		if includeHistory {
			messages = append(messages, map[string]any{"role": "assistant", "content": []map[string]string{{"type": " OUTPUT_TEXT ", "text": submittedText}}})
		}
		body, err := common.Marshal(map[string]any{"input": messages})
		require.NoError(test, err)
		request := input
		request.Body, request.Group = body, group
		require.Nil(test, StartPromptGuard(context.WithValue(test.Context(), common.RequestIdKey, id), plugin, &instance, request))
	}
	require.Nil(t, StartPromptGuard(context.WithValue(t.Context(), common.RequestIdKey, requestID), plugin, &instance, input))
	snapshot := model.PromptGuardRequestMetadata{
		GuardProtocol: "openai_responses", GuardTransport: "websocket", GuardProvider: "OpenAI", GuardUsername: "authenticated-reviewer", GuardUserEmail: "reviewer@example.test",
		GuardPromptLength: utf8.RuneCountInString(fullScan), GuardMessageCount: 2,
	}
	var queued model.PromptGuardJob
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
		if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) && assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State) {
			queued = jobs[0]
		}
	}, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, snapshot, queued.PromptGuardRequestMetadata)
	key := promptGuardPayloadKey(queued.Ref())
	t.Cleanup(func() {
		assert.NoError(t, client.Del(context.Background(), key, promptGuardAdmissionKey(queued.Ref())).Err())
	})
	sealed, err := client.Get(t.Context(), key).Bytes()
	require.NoError(t, err)
	assert.Greater(t, len(sealed), 6*ModerationObservationMaxBytes+4096, "the old serialized-payload cap would also reject this job")
	assert.False(t, strings.Contains(string(sealed), submittedText), "queued input stays encrypted")
	decoded, _, err := readPromptGuardPayload(t.Context(), client, queued.Ref())
	require.NoError(t, err)
	require.Len(t, decoded, 2)
	assert.Equal(t, submittedText, decoded[0])
	assert.True(t, decoded[1] == history, "queued text is neither truncated nor changed across chunk boundaries")
	assert.Equal(t, common.GenerateHMAC("content-moderation/prompt-fingerprint/v1\x00"+fullScan), queued.PromptHash)
	ttl, err := client.PTTL(t.Context(), key).Result()
	require.NoError(t, err)
	assert.Positive(t, ttl)
	assert.LessOrEqual(t, ttl, promptGuardJobLifetime)
	other := queued.Ref()
	other.ID++
	otherKey := promptGuardPayloadKey(other)
	require.NoError(t, client.Set(t.Context(), otherKey, sealed, time.Minute).Err())
	t.Cleanup(func() { assert.NoError(t, client.Del(context.Background(), otherKey).Err()) })
	_, _, err = readPromptGuardPayload(t.Context(), client, other)
	require.Error(t, err, "a ciphertext does not authorize another job")
	previousOptionMap := common.OptionMap
	common.OptionMap = map[string]string{}
	t.Cleanup(func() { common.OptionMap = previousOptionMap })
	require.NoError(t, database.Create(&model.Option{Key: request_plugin_setting.InstancesOption, Value: string(active)}).Error)
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	pausedVersion, err := model.SaveModerationRiskControl(t.Context(), version, false)
	require.NoError(t, err)
	var workers sync.WaitGroup
	assert.False(t, schedulePromptGuardJobs(t.Context(), &workers, time.Now()))
	workers.Wait()
	assert.False(t, processDurablePromptGuard(t.Context(), client, instance))
	paused := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
	assert.Equal(t, "off", paused.EffectiveMode)
	require.NotNil(t, paused.Jobs)
	assert.EqualValues(t, 1, paused.Jobs.Queued)
	assert.Zero(t, calls.Load())
	require.NoError(t, client.Get(t.Context(), key).Err(), "an admitted job can still run after resuming")
	_, err = model.SaveModerationRiskControl(t.Context(), pausedVersion, true)
	require.NoError(t, err)
	beforeGuard := ReadPromptGuardTelemetry(0).GuardMetrics
	func() {
		target := (promptGuardEndpoint{URL: provider.URL}).CompletionTarget()
		require.NotNil(t, target)
		for range 16 {
			release := acquirePromptGuardNode(target)
			require.NotNil(t, release)
			defer release()
		}
		for range cap(promptGuardGlobal) {
			select {
			case promptGuardGlobal <- struct{}{}:
				defer func() { <-promptGuardGlobal }()
			default:
				t.Fatal("the isolated foreground slots must be available for this fixture")
			}
		}
		require.True(t, processDurablePromptGuard(t.Context(), client, instance))
	}()
	guard := ReadPromptGuardTelemetry(0).GuardMetrics
	assert.Equal(t, beforeGuard.Blocked+1, guard.Blocked, "a background block verdict counts without enforcing a client rejection")
	assert.Equal(t, beforeGuard.LatencyCount+1, guard.LatencyCount)
	assert.Equal(t, beforeGuard.BulkheadFull, guard.BulkheadFull)
	audits, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 2})
	require.NoError(t, err)
	require.Len(t, audits, 1, "a claimed background job does not depend on a synchronous slot")
	assert.Equal(t, model.ModerationAuditHit, audits[0].Decision)
	assert.Equal(t, "violent", audits[0].Category)
	assert.Equal(t, "critical", audits[0].GuardRiskLevel)
	assert.Equal(t, "unsafe", audits[0].GuardSafety)
	assert.Equal(t, "fixture", audits[0].GuardEndpoint)
	assert.Equal(t, plannedChunks, audits[0].GuardChunkCount)
	assert.Equal(t, "sileader/qwen3guard:0.6b", audits[0].ActualEngineModel)
	assert.Equal(t, snapshot, audits[0].PromptGuardRequestMetadata)
	assert.Equal(t, queued.ID, audits[0].GuardJobID)
	assert.Equal(t, "qwen3guard-openai", audits[0].GuardScanner)
	assert.Equal(t, "priority/v1", audits[0].GuardPolicy)
	assert.Equal(t, "block", audits[0].GuardAction, "the asynchronous scanner verdict is not an enforced block")
	issues := PromptGuardAuditIssues(audits[0])
	require.NotNil(t, issues)
	require.Len(t, *issues, 1)
	assert.Equal(t, "violent", (*issues)[0].Category)
	assert.Equal(t, "block", (*issues)[0].Action)
	assert.Empty(t, audits[0].InputExcerpt)
	assert.Empty(t, audits[0].RiskHash)
	assert.Empty(t, audits[0].HitEmail)
	assert.True(t, audits[0].HasFullPrompt)
	listed, err := common.Marshal(audits[0])
	require.NoError(t, err)
	assert.NotContains(t, string(listed), submittedText)
	assert.Empty(t, audits[0].FullPromptCiphertext)
	stored, err := ReadPromptGuardAuditInput(t.Context(), audits[0].ID)
	require.NoError(t, err)
	assert.True(t, stored == auditClip(fullScan, maxPromptGuardAuditInputRunes)+"…", "display retention does not limit the scanned input")
	completedRuntime := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
	assert.Equal(t, "stale", completedRuntime.Status, "a healthy scanner does not prove the scheduler is running")
	assert.Equal(t, "worker_heartbeat_stale", completedRuntime.HealthReason)
	assert.Equal(t, unchecked.ProcessedTotal+1, completedRuntime.ProcessedTotal)
	assert.Positive(t, completedRuntime.LastProcessedAt)
	assert.Zero(t, completedRuntime.WorkerActive)
	jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, model.PromptGuardJobDone, jobs[0].State)
	assert.Equal(t, audits[0].ID, jobs[0].AuditID)
	assert.Empty(t, jobs[0].InputExcerpt)
	_, err = client.Get(t.Context(), key).Result()
	assert.ErrorIs(t, err, redis.Nil)
	logBytes, err := os.ReadFile(traceFile.Name())
	require.NoError(t, err)
	logText := string(logBytes)
	for _, private := range []string{submittedText, scannerKey, scannerExtra, provider.URL, "reviewer@example.test", "authenticated-reviewer", "private key label", queued.EventKey} {
		assert.NotContains(t, logText, private)
	}
	for _, name := range []string{"prompt_audit.job_enqueued", "prompt_audit.started", "prompt_audit.scan_chunk_started", "prompt_audit.scan_chunk_completed", "prompt_audit.scan_chunks_aggregated", "prompt_audit.processed", "prompt_audit.finding_recorded"} {
		logged := findEvent(logText, name, queued.ID)
		assert.Equal(t, requestID, logged.Get("request_id").Str, name)
		assert.Equal(t, "websocket", logged.Get("transport").Str, name)
		assert.EqualValues(t, 52, logged.Get("api_key_id").Int(), name)
		assert.False(t, logged.Get("upstream_dispatched").Exists(), "an async verdict cannot prove model dispatch state")
	}
	chunk := findEvent(logText, "prompt_audit.scan_chunk_completed", queued.ID)
	assert.EqualValues(t, 1, chunk.Get("chunk_index").Int())
	assert.EqualValues(t, plannedChunks, chunk.Get("chunk_total").Int())
	assert.EqualValues(t, utf8.RuneCountInString(submittedText), chunk.Get("chunk_chars").Int())
	assert.Equal(t, "fixture", chunk.Get("guard_endpoint_id").Str)
	assert.True(t, chunk.Get("latency_ms").Exists())
	finding := findEvent(logText, "prompt_audit.finding_recorded", queued.ID)
	assert.EqualValues(t, audits[0].ID, finding.Get("event_id").Int())
	assert.Equal(t, model.ModerationAuditHit, finding.Get("decision").Str)
	assert.Equal(t, unchecked.EnqueuedTotal+1, PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance}).EnqueuedTotal)

	t.Run("a retryable scanner error keeps the payload and reports the saved retry", func(t *testing.T) {
		const retryID = "guard-retry-fixture"
		submitGuard(t, retryID, input.Group, false)
		filter := model.PromptGuardJobFilter{RequestID: retryID, Limit: 2}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), filter)
			if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) {
				assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State)
			}
		}, 5*time.Second, 10*time.Millisecond)
		nextStatus.Store(http.StatusTooManyRequests)
		processDurablePromptGuard(t.Context(), client, instance)
		jobs, _, err := model.ListPromptGuardJobs(t.Context(), filter)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		job := jobs[0]
		assert.Equal(t, model.PromptGuardJobRetry, job.State)
		assert.Equal(t, PromptGuardUnavailable, job.LastErrorCode)
		assert.Positive(t, job.NextAttemptAt)
		runtime := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
		assert.Equal(t, completedRuntime.FailedTotal+1, runtime.FailedTotal)
		assert.Equal(t, completedRuntime.ProcessedTotal, runtime.ProcessedTotal)
		assert.Equal(t, completedRuntime.LastProcessedAt, runtime.LastProcessedAt)
		assert.Equal(t, PromptGuardUnavailable, runtime.LastErrorCode)
		assert.Equal(t, "http_error", runtime.LastErrorKind)
		assert.Equal(t, http.StatusTooManyRequests, runtime.LastErrorHTTPStatus)
		assert.Positive(t, runtime.LastErrorAt)
		payloadKey := promptGuardPayloadKey(job.Ref())
		t.Cleanup(func() {
			assert.NoError(t, client.Del(context.Background(), payloadKey, promptGuardAdmissionKey(job.Ref())).Err())
			assert.NoError(t, database.Delete(&model.PromptGuardJob{}, job.ID).Error)
		})
		assert.NoError(t, client.Get(t.Context(), payloadKey).Err())
		logBytes, err := os.ReadFile(traceFile.Name())
		require.NoError(t, err)
		logText := string(logBytes)
		assert.NotContains(t, logText, scannerExtra)
		failure := findEvent(logText, "prompt_audit.scan_chunk_failed", job.ID)
		assert.EqualValues(t, http.StatusTooManyRequests, failure.Get("http_status").Int())
		assert.Equal(t, "http_error", failure.Get("error_kind").Str)
		state := findEvent(logText, "prompt_audit.process_failed", job.ID)
		assert.Equal(t, "retry", state.Get("status").Str)
		assert.Equal(t, job.NextAttemptAt, state.Get("next_attempt_at").Int())
	})

	t.Run("a replaced claim cannot send the next fragment or remove the replacement payload", func(t *testing.T) {
		const requestID = "guard-lease-takeover-fixture"
		submitGuard(t, requestID, input.Group, true)
		filter := model.PromptGuardJobFilter{RequestID: requestID, Limit: 2}
		var queuedID int64
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), filter)
			if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) && assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State) {
				queuedID = jobs[0].ID
			}
		}, 5*time.Second, 10*time.Millisecond)
		takeover := make(chan *model.PromptGuardJob, 1)
		claimNext := func() {
			oldClaims, _, err := model.ListPromptGuardJobs(t.Context(), filter)
			if !assert.NoError(t, err) || !assert.Len(t, oldClaims, 1) || !assert.Equal(t, model.PromptGuardJobProcessing, oldClaims[0].State) {
				return
			}
			expired := time.Unix(oldClaims[0].LeaseUntil, 0)
			recovered, err := model.ReclaimPromptGuardJobs(t.Context(), expired, promptGuardStagingTimeout)
			if !assert.NoError(t, err) || !assert.Len(t, recovered, 1) {
				return
			}
			assert.Equal(t, oldClaims[0].Ref(), recovered[0].Ref)
			assert.Equal(t, model.PromptGuardJobRetry, recovered[0].State)
			replacement, err := model.ClaimPromptGuardJob(t.Context(), instance.ID, expired, promptGuardJobLease)
			if assert.NoError(t, err) {
				takeover <- replacement
			}
		}
		onFirstChunk.Store(&claimNext)
		t.Cleanup(func() { onFirstChunk.Store(nil) })
		before := calls.Load()
		processDurablePromptGuard(t.Context(), client, instance)
		var replacement *model.PromptGuardJob
		select {
		case replacement = <-takeover:
		default:
			t.Fatal("expected a replacement claim during the first scanner call")
		}
		require.NotNil(t, replacement)
		assert.EqualValues(t, 1, calls.Load()-before, "the replaced worker must not contact the scanner again")
		assert.Equal(t, queuedID, replacement.ID)
		assert.EqualValues(t, 2, replacement.ClaimVersion)
		retained, _, err := model.ListPromptGuardJobs(t.Context(), filter)
		require.NoError(t, err)
		require.Len(t, retained, 1)
		assert.Equal(t, model.PromptGuardJobProcessing, retained[0].State)
		assert.Equal(t, replacement.ClaimVersion, retained[0].ClaimVersion)
		assert.Zero(t, retained[0].AuditID)
		payloadKey := promptGuardPayloadKey(replacement.Ref())
		t.Cleanup(func() {
			assert.NoError(t, client.Del(context.Background(), payloadKey, promptGuardAdmissionKey(replacement.Ref())).Err())
		})
		assert.NoError(t, client.Get(t.Context(), payloadKey).Err())
		logs, err := os.ReadFile(traceFile.Name())
		require.NoError(t, err)
		failure := findEvent(string(logs), "prompt_audit.scan_chunk_failed", queuedID)
		assert.EqualValues(t, 2, failure.Get("chunk_index").Int())
		assert.Equal(t, "processing_lease_lost", failure.Get("error_kind").Str)

		processPromptGuardClaim(t.Context(), client, instance, replacement, model.ActiveSitePromptGuardActivation())
		completed, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 2})
		require.NoError(t, err)
		require.Len(t, completed, 1, "only the replacement may persist its verdict")
		assert.Equal(t, replacement.ID, completed[0].GuardJobID)
		assert.Equal(t, model.ModerationAuditHit, completed[0].Decision)
		assert.ErrorIs(t, client.Get(t.Context(), payloadKey).Err(), redis.Nil)
	})

	for _, scenario := range []struct {
		name       string
		duringScan bool
		wantCalls  int32
	}{
		{name: "scope changes before a queued job is dispatched"},
		{name: "scope changes during the first chunk", duringScan: true, wantCalls: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Cleanup(func() {
				onFirstChunk.Store(nil)
				require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(active)}))
			})
			narrowed := instance
			narrowed.Global, narrowed.Groups = false, []string{"another-group"}
			saved, err := common.Marshal([]request_plugin_setting.Instance{narrowed})
			require.NoError(t, err)
			requestID := common.GetUUID()
			submitGuard(t, requestID, "original-group", true)
			filter := model.PromptGuardJobFilter{RequestID: requestID, Limit: 2}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				jobs, _, err := model.ListPromptGuardJobs(t.Context(), filter)
				if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) {
					assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State)
				}
			}, 5*time.Second, 10*time.Millisecond)
			replace := func() {
				assert.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(saved)}))
			}
			if scenario.duringScan {
				onFirstChunk.Store(&replace)
			} else {
				replace()
			}
			before := calls.Load()
			processDurablePromptGuard(t.Context(), client, instance)
			assert.Equal(t, scenario.wantCalls, calls.Load()-before)
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), filter)
			require.NoError(t, err)
			require.Len(t, jobs, 1)
			assert.Equal(t, model.PromptGuardJobFailed, jobs[0].State)
			assert.Equal(t, "settings_changed", jobs[0].LastErrorCode)
			assert.Zero(t, jobs[0].AuditID)
			_, err = client.Get(t.Context(), promptGuardPayloadKey(jobs[0].Ref())).Result()
			assert.ErrorIs(t, err, redis.Nil)
		})
	}

	t.Run("one worker drains queued jobs without a periodic poll", func(t *testing.T) {
		before := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
		requestIDs := []string{"guard-backlog-first", "guard-backlog-second"}
		for _, requestID := range requestIDs {
			submitGuard(t, requestID, input.Group, false)
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			status := lifecycle.submissions.status()
			assert.Zero(probe, status.Active+status.Pending, "both publication notifications must have been sent")
			for _, requestID := range requestIDs {
				jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
				if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) {
					assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State)
				}
			}
		}, 5*time.Second, 10*time.Millisecond)
		run, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go runPromptGuardWorkers(run, done, time.Hour)
		t.Cleanup(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("Prompt Guard workers did not shut down")
			}
		})
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			for _, requestID := range requestIDs {
				jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
				if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) {
					assert.Equal(probe, model.PromptGuardJobDone, jobs[0].State)
					assert.Equal(probe, 1, jobs[0].Attempts)
					assert.Positive(probe, jobs[0].AuditID)
				}
			}
			runtime := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
			assert.Equal(probe, "running", runtime.Status)
			assert.Empty(probe, runtime.HealthReason)
			assert.Equal(probe, before.ProcessedTotal+2, runtime.ProcessedTotal)
			assert.Zero(probe, runtime.WorkerActive)
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("a failed payload write leaves a durable failure instead of a visible queue entry", func(t *testing.T) {
		before := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
		closed := redis.NewClient(&redis.Options{Addr: address})
		require.NoError(t, closed.Close())
		common.RDB = closed
		t.Cleanup(func() { common.RDB = client })
		const requestID = "guard-unpublished-fixture"
		submitGuard(t, requestID, input.Group, false)
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
			if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) {
				assert.Equal(probe, model.PromptGuardJobFailed, jobs[0].State)
				assert.Equal(probe, "payload_store_failed", jobs[0].LastErrorCode)
				assert.Zero(probe, jobs[0].Attempts)
			}
			runtime := PromptGuardRuntime(t.Context(), []request_plugin_setting.Instance{instance})
			assert.Equal(probe, before.EnqueuedTotal, runtime.EnqueuedTotal)
			assert.Equal(probe, before.DroppedTotal+1, runtime.DroppedTotal)
			assert.Equal(probe, before.FailedTotal, runtime.FailedTotal, "an unpublished job never reached a worker")
			assert.Equal(probe, "payload_store_failed", runtime.LastErrorCode)
			assert.Equal(probe, "payload_store_unavailable", runtime.HealthReason)
		}, 5*time.Second, 10*time.Millisecond)
		claim, err := model.ClaimPromptGuardJob(t.Context(), instance.ID, time.Now(), promptGuardJobLease)
		require.NoError(t, err)
		assert.Nil(t, claim)
	})

	t.Run("async snapshots wait for a worker and own their input", func(test *testing.T) {
		idle := func() bool {
			status := lifecycle.submissions.status()
			return status.Active+status.Pending == 0
		}
		require.Eventually(test, idle, 5*time.Second, 10*time.Millisecond)
		blockers, release := context.WithCancel(test.Context())
		test.Cleanup(func() {
			release()
			require.Eventually(test, idle, 5*time.Second, 10*time.Millisecond)
		})
		for range 2 {
			require.True(test, lifecycle.submissions.tryStart(blockers, moderationJob{instance: instance.ID, workers: 2, run: func(ctx context.Context) {
				<-ctx.Done()
			}}))
		}
		before := PromptGuardRuntime(test.Context(), []request_plugin_setting.Instance{instance})
		invalid := input
		invalid.Body = []byte(`{"input":`)
		invalidCtx := context.WithValue(test.Context(), common.RequestIdKey, "guard-deferred-invalid")
		require.Nil(test, StartPromptGuard(invalidCtx, plugin, &instance, invalid))
		assert.Equal(test, before.DroppedTotal, PromptGuardRuntime(test.Context(), []request_plugin_setting.Instance{instance}).DroppedTotal, "the request thread must not extract a snapshot")

		const ownedID = "guard-owned-input"
		ownedBody, err := common.Marshal(map[string]string{"input": submittedText})
		require.NoError(test, err)
		owned := input
		owned.Body = ownedBody
		request, cancel := context.WithCancel(context.WithValue(test.Context(), common.RequestIdKey, ownedID))
		defer cancel()
		require.Nil(test, StartPromptGuard(request, plugin, &instance, owned))
		cancel()
		clear(owned.Body)
		release()

		require.Eventually(test, idle, 5*time.Second, 10*time.Millisecond)
		stats := PromptGuardRuntime(test.Context(), []request_plugin_setting.Instance{instance})
		assert.Equal(test, before.DroppedTotal+1, stats.DroppedTotal)
		assert.Equal(test, "snapshot_invalid", stats.LastErrorCode)
		assert.Equal(test, before.EnqueuedTotal+1, stats.EnqueuedTotal)
		jobs, _, err := model.ListPromptGuardJobs(test.Context(), model.PromptGuardJobFilter{RequestID: ownedID, Limit: 2})
		require.NoError(test, err)
		require.Len(test, jobs, 1)
		assert.Equal(test, model.PromptGuardJobQueued, jobs[0].State)
		test.Cleanup(func() { RemovePromptGuardPayloads(context.Background(), []model.PromptGuardJobRef{jobs[0].Ref()}) })
		parts, _, err := readPromptGuardPayload(test.Context(), client, jobs[0].Ref())
		require.NoError(test, err)
		assert.Equal(test, []string{submittedText}, parts)
	})

	t.Run("shutdown waits for staged payload cleanup", func(test *testing.T) {
		const publishedID = "guard-published-before-shutdown"
		submitGuard(test, publishedID, input.Group, false)
		var published model.PromptGuardJobRef
		require.EventuallyWithT(test, func(check *assert.CollectT) {
			jobs, _, err := model.ListPromptGuardJobs(test.Context(), model.PromptGuardJobFilter{RequestID: publishedID, Limit: 1})
			assert.Zero(check, lifecycle.submissions.status().Active)
			if assert.NoError(check, err) && assert.Len(check, jobs, 1) && assert.Equal(check, model.PromptGuardJobQueued, jobs[0].State) {
				published = jobs[0].Ref()
			}
		}, 5*time.Second, 10*time.Millisecond)
		test.Cleanup(func() { RemovePromptGuardPayloads(context.Background(), []model.PromptGuardJobRef{published}) })

		stagedIDs := []string{"guard-first-staging-during-shutdown", "guard-second-staging-during-shutdown"}
		staging := redis.NewClient(&redis.Options{Addr: address})
		resume := make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		hook := promptGuardStagingHook{written: make(chan struct{}, len(stagedIDs)), canceled: make(chan error, len(stagedIDs)), release: resume}
		staging.AddHook(hook)
		common.RDB = staging
		stop := StartPromptGuardWorkers()
		test.Cleanup(func() {
			release()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			assert.NoError(test, stop(ctx))
			common.RDB = client
			assert.NoError(test, staging.Close())
		})
		for _, id := range stagedIDs {
			submitGuard(test, id, input.Group, false)
		}
		for range stagedIDs {
			select {
			case <-hook.written:
			case <-time.After(5 * time.Second):
				test.Fatal("the encrypted payload did not reach Redis")
			}
		}
		staged := make([]model.PromptGuardJobRef, 0, len(stagedIDs))
		for _, id := range stagedIDs {
			jobs, _, err := model.ListPromptGuardJobs(test.Context(), model.PromptGuardJobFilter{RequestID: id, Limit: 1})
			require.NoError(test, err)
			require.Len(test, jobs, 1)
			require.Equal(test, model.PromptGuardJobStaging, jobs[0].State)
			staged = append(staged, jobs[0].Ref())
		}
		for _, ref := range staged {
			keys, err := client.Exists(test.Context(), promptGuardPayloadKey(ref), promptGuardAdmissionKey(ref)).Result()
			require.NoError(test, err)
			require.EqualValues(test, 2, keys)
		}
		const waitingID = "guard-waiting-during-shutdown"
		submitGuard(test, waitingID, input.Group, false)
		require.Equal(test, 1, lifecycle.submissions.status().Pending)
		before := ReadPromptGuardTelemetry(0)

		shutdown, cancel := context.WithCancel(test.Context())
		cancel()
		assert.ErrorIs(test, stop(shutdown), context.Canceled, "the staged admission has not finished")
		for range stagedIDs {
			select {
			case err := <-hook.canceled:
				assert.ErrorIs(test, err, context.Canceled, "shutdown must cancel the admission, not wait for its own timeout")
			case <-time.After(5 * time.Second):
				test.Fatal("shutdown did not cancel the admission context")
			}
		}
		const lateID = "guard-request-after-shutdown"
		submitGuard(test, lateID, input.Group, false)
		assert.ErrorIs(test, stop(shutdown), context.Canceled, "cleanup is still waiting to run")
		release()
		ctx, stopWaiting := context.WithTimeout(test.Context(), 5*time.Second)
		defer stopWaiting()
		require.NoError(test, stop(ctx))
		require.NoError(test, stop(shutdown), "a drained stop remains successful")
		for index, id := range stagedIDs {
			jobs, _, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{RequestID: id, Limit: 1})
			require.NoError(test, err)
			require.Len(test, jobs, 1)
			assert.Equal(test, model.PromptGuardJobFailed, jobs[0].State)
			assert.Equal(test, "admission_shutdown", jobs[0].LastErrorCode)
			assert.Zero(test, jobs[0].Attempts)
			keys, err := client.Exists(ctx, promptGuardPayloadKey(staged[index]), promptGuardAdmissionKey(staged[index])).Result()
			require.NoError(test, err)
			assert.Zero(test, keys, "shutdown only returns after the unpublished ciphertext is removed")
		}
		for _, id := range []string{waitingID, lateID} {
			jobs, _, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{RequestID: id, Limit: 1})
			require.NoError(test, err)
			assert.Empty(test, jobs, "unstarted admission must not create a job")
		}
		parts, _, err := readPromptGuardPayload(ctx, client, published)
		require.NoError(test, err)
		assert.Equal(test, []string{submittedText}, parts, "published jobs survive shutdown")
		after := ReadPromptGuardTelemetry(0)
		assert.Equal(test, before.EnqueuedTotal, after.EnqueuedTotal)
		assert.Equal(test, before.DroppedTotal+4, after.DroppedTotal)
		require.True(test, moderationLargePayloadBudget.TryAcquire(maxModerationLargePayloadBytes), "all retained admission buffers must be released")
		moderationLargePayloadBudget.Release(maxModerationLargePayloadBytes)
	})
}

func TestPromptGuardRuntimeLatencyAndRecordFailures(t *testing.T) {
	t.Run("the latency distribution includes zero and failed verdicts", func(t *testing.T) {
		metrics := new(promptGuardMetricsAccumulator)
		assert.Zero(t, metrics.snapshot().LatencyCount)
		for _, result := range []PromptGuardResult{
			{DurationMS: 0}, {DurationMS: 120, Code: PromptGuardBlocked}, {DurationMS: 20, severity: promptGuardWarn},
			{DurationMS: 400, Code: PromptGuardUnavailable, health: PromptGuardEndpointStatus{Status: "timeout"}, failovers: 2, bulkheadHits: 1},
			{DurationMS: 100, Code: PromptGuardInvalid},
		} {
			metrics.observe(result)
		}
		assert.Equal(t, PromptGuardMetrics{Total: 5, Allowed: 1, Flagged: 1, Blocked: 1, Unavailable: 1, Invalid: 1, Timeouts: 1,
			Failovers: 2, BulkheadFull: 1, LatencyCount: 5, LatencyAvgMS: 128, LatencyP50MS: 100, LatencyP95MS: 120, LatencyP99MS: 120,
			LatencyMaxMS: 400}, metrics.snapshot())
	})
	t.Run("a database write error does not change the synchronous decision", func(t *testing.T) {
		useProviderPluginDatabase(t)
		scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: PII"}}]}`)
		}))
		t.Cleanup(scanner.Close)
		settings, err := common.Marshal(map[string]any{"promptGuardMode": "blocking",
			"promptGuardEndpoints": []map[string]any{{"name": "fixture", "url": scanner.URL}}})
		require.NoError(t, err)
		instance := request_plugin_setting.Instance{ID: "guard-record-write-fixture", Plugin: "content-moderation", Enabled: true, Config: settings}
		ctx, stop := WithModerationRiskControl(context.WithValue(t.Context(), common.RequestIdKey, "guard-record-write"), context.Background())
		t.Cleanup(stop)
		before := ReadPromptGuardTelemetry(0).GuardMetrics
		decision := startPromptGuard(ctx, &instance, PromptGuardInput{
			ModerationAuditRequest: ModerationAuditRequest{Stage: "ingress", UserID: 71}, Format: "openai_responses",
			Path: "/v1/responses", Body: []byte(`{"input":"Synthetic test prompt"}`),
		})
		require.NotNil(t, decision)
		select {
		case result := <-decision:
			assert.Equal(t, PromptGuardBlocked, result.Code)
		case <-time.After(4 * time.Second):
			t.Fatal("the synchronous scan did not return")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			after := ReadPromptGuardTelemetry(0).GuardMetrics
			assert.Equal(probe, before.RecordFailed+1, after.RecordFailed)
			assert.Equal(probe, before.Blocked+1, after.Blocked)
			assert.Equal(probe, before.LatencyCount+1, after.LatencyCount)
		}, 3*time.Second, 10*time.Millisecond)
	})
}

func TestPromptGuardAuditInputRetainsBoundedUnicodeAndRejectsAReplacedCiphertext(t *testing.T) {
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	connection, err := database.DB()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, connection.Close()) })
	previousDB := model.DB
	model.DB = database
	t.Cleanup(func() { model.DB = previousDB })
	require.NoError(t, database.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}))
	deadline := time.Now().Add(time.Hour).Unix()
	newEvent := func(key string) model.ContentModerationAudit {
		return model.ContentModerationAudit{EventKey: key, RequestID: key, InstanceID: "guard", Engine: PromptGuardEngine,
			Decision: model.ModerationAuditBlock, CreatedAt: time.Now().Unix(), ExpiresAt: deadline}
	}
	prefix := strings.Repeat("林", 65535)
	first := newEvent("original")
	retainPromptGuardAuditInput(&first, " \x00"+prefix+"⛄Z ")
	require.NotEmpty(t, first.FullPromptCiphertext)
	assert.NotContains(t, string(first.FullPromptCiphertext), "林林林")
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &first))
	actual, err := ReadPromptGuardAuditInput(t.Context(), first.ID)
	require.NoError(t, err)
	assert.True(t, actual == prefix+"⛄…", "stored input must obey the same character cap as Sub2API")

	second := newEvent("replacement")
	second.FullPromptCiphertext = first.FullPromptCiphertext
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &second))
	actual, err = ReadPromptGuardAuditInput(t.Context(), second.ID)
	require.Error(t, err)
	assert.Empty(t, actual)
}

func collectPromptGuardInput(ctx context.Context, input PromptGuardInput, latestOnly bool) ([]string, int, bool) {
	text, complete := planPromptGuardInput(ctx, input, latestOnly)
	if !complete {
		return nil, 0, false
	}
	var parts []string
	for _, part := range text.parts {
		var joined strings.Builder
		for fragment := range part.fragments {
			joined.WriteString(fragment)
		}
		parts = append(parts, joined.String())
	}
	return parts, text.messageCount, true
}

func TestPromptGuardSystemOneUsesStableTranscriptAndPrioritizesState(t *testing.T) {
	input := PromptGuardInput{Format: "task", Path: "/v1/systemone"}
	transcripts := []string{
		`{"model":"jev-latest","questions":{"color":{"type":"noul","instructions":"Pick a color","options":{"blue":"Sky","green":"Leaf"}},"animal":{"type":"noul","instructions":"Pick an animal"}},"extra":{"version":"draft"},"state":{"label":"garden","text":"A new plan"}}`,
		`{"state":{"text":"A new plan","label":"garden"},"extra":{"version":"draft"},"questions":{"animal":{"instructions":"Pick an animal","type":"noul"},"color":{"options":{"green":"Leaf","blue":"Sky"},"instructions":"Pick a color","type":"noul"}},"model":"jev-latest"}`,
	}
	for _, body := range transcripts {
		input.Body = []byte(body)
		parts, count, complete := collectPromptGuardInput(t.Context(), input, false)
		require.True(t, complete)
		assert.Equal(t, 16, count)
		assert.Equal(t, "typesafe_systemone", input.protocol())
		assert.Equal(t, []string{"A new plan", strings.Join([]string{
			"animal", "Pick an animal", "color", "Pick a color", "options", "blue", "Sky", "green", "Leaf", "extra", "version", "draft", "label", "garden", "text",
		}, "\n\n")}, parts)
	}
}

func TestPromptGuardCountsNormalizedTextSegmentsByAuditMode(t *testing.T) {
	const body = `{"input":[{"role":"user","content":"old"},{"role":"assistant","content":[{"type":"output_text","text":"  甲  "},{"type":"output_text","text":"乙"}]},{"role":"user","content":[{"type":"input_text","text":"  🌱 Replant  "},{"type":"input_image","image_url":"data:image/png;base64,AA=="},{"type":"input_text","text":"please"}]}]}`
	input := PromptGuardInput{Format: "openai_responses", Path: "/v1/responses", Body: []byte(body)}
	for _, fixture := range []struct {
		name       string
		latestOnly bool
		parts      []string
		count      int
	}{
		{"full audit counts every eligible text segment", false, []string{"please", "old\n\n甲\n\n乙\n\n🌱 Replant"}, 5},
		{"latest turn joins current user text and counts preceding output segments", true, []string{"🌱 Replant\n\nplease", "甲\n\n乙"}, 3},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			parts, count, complete := collectPromptGuardInput(t.Context(), input, fixture.latestOnly)
			require.True(t, complete)
			assert.Equal(t, fixture.parts, parts)
			assert.Equal(t, fixture.count, count)
		})
	}
}

func TestPromptGuardLongHistoryKeepsSelectedTurnScope(t *testing.T) {
	longText := strings.Repeat("旧", ModerationObservationMaxBytes/3+1)
	for _, fixture := range []struct {
		name   string
		format string
		body   string
		parts  []string
		count  int
	}{
		{
			name: "Responses keeps the latest input and the nearest preceding output", format: "openai_responses",
			body:  `{"input":[{"role":"user","content":"` + longText + `"},{"role":"assistant","content":[{"type":"output_text","text":"Use rich soil"},{"type":"output_text","text":"Water lightly"}]},{"role":"developer","content":"Reply briefly"},{"role":"user","content":" 🌱 Replant "},{"role":"user","content":"please"},{"role":"assistant","content":"` + longText + `"}]}`,
			parts: []string{"🌱 Replant\n\nplease", "Use rich soil\n\nWater lightly"},
			count: 3,
		},
		{
			name: "chat skips older output and system text", format: "openai",
			body:  `{"messages":[{"role":"system","content":"` + longText + `"},{"role":"user","content":"old question"},{"role":"assistant","content":"` + longText + `"},{"role":"user","content":"another question"},{"role":"assistant","content":"A small pot"},{"role":"user","content":"Which soil?"}]}`,
			parts: []string{"Which soil?", "A small pot"},
			count: 2,
		},
		{
			name: "Gemini has no preceding output", format: "gemini",
			body:  `{"systemInstruction":{"parts":[{"text":"` + longText + `"}]},"contents":[{"parts":[{"text":"Plant a seed"}]}]}`,
			parts: []string{"Plant a seed"},
			count: 1,
		},
		{
			name: "long current input remains eligible", format: "openai_responses",
			body:  `{"input":[{"role":"assistant","content":"Use rich soil"},{"role":"user","content":"` + longText + `"}]}`,
			parts: []string{longText, "Use rich soil"},
			count: 2,
		},
		{
			name: "no user text requires the full transcript", format: "claude",
			body:  `{"system":"` + longText + `","messages":[{"role":"assistant","content":"Use rich soil"}]}`,
			parts: []string{"Use rich soil", longText},
			count: 2,
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			input := PromptGuardInput{Format: fixture.format, Body: []byte(fixture.body)}
			parts, count, complete := collectPromptGuardInput(t.Context(), input, true)
			require.True(t, complete)
			require.Len(t, parts, len(fixture.parts))
			for index, part := range parts {
				assert.True(t, part == fixture.parts[index], "unexpected selected transcript part %d", index+1)
			}
			assert.Equal(t, fixture.count, count)
		})
	}
}

func TestPromptGuardAlphaSearchUsesProtocolTranscript(t *testing.T) {
	for _, fixture := range []struct {
		name, body string
		want       []string
	}{
		{"structured Responses input", `{"instructions":"Be brief","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"latest news"}]}]}`, []string{"latest news", "Be brief"}},
		{"chat input takes precedence", `{"messages":[{"role":"user","content":"chat transcript"}],"input":"other transcript"}`, []string{"chat transcript"}},
		{"Gemini input fallback", `{"contents":[{"parts":[{"text":"media transcript"}]}]}`, []string{"media transcript"}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			input := PromptGuardInput{Format: "openai_alpha_search", Path: "/v1/alpha/search", Body: []byte(fixture.body)}
			parts, _, complete := collectPromptGuardInput(t.Context(), input, false)
			require.True(t, complete)
			assert.Equal(t, fixture.want, parts)
		})
	}
}

func TestPromptGuardProtocolTranscriptForBatchAndMediaInputs(t *testing.T) {
	for _, fixture := range []struct {
		name, format, path, protocol, body string
		want                               []string
		count                              int
		latestOnly                         bool
	}{
		{
			name: "Gemini batch includes grouped system instructions", format: "gemini", protocol: "gemini",
			body:  `{"systemInstruction":[{"parts":[{"text":"Review captions"},{"inlineData":{"data":"image fixture"}}]}],"requests":[{"content":{"parts":[{"text":"first caption"}]}},{"system_instruction":[{"parts":[{"text":"Keep it brief"}]}],"content":{"parts":[{"text":"second caption"}]}}]}`,
			want:  []string{"second caption", "Review captions\n\nfirst caption\n\nKeep it brief"},
			count: 4,
		},
		{
			name: "Gemini prediction counts each instance", format: "gemini", protocol: "gemini",
			body:  `{"instances":[{"prompt":"a field of flowers","description":"other metadata"},{"prompt":"a field of flowers"}]}`,
			want:  []string{"a field of flowers", "a field of flowers"},
			count: 2,
		},
		{
			name: "Gemini reads text independently of part metadata", format: "gemini", protocol: "gemini",
			body:  `{"system_instruction":[{"parts":[{"type":"metadata","text":"Use short labels"}]}],"contents":[{"role":"model","parts":[{"type":"annotation","text":"An earlier caption"}]},{"role":"user","parts":[{"type":"metadata","text":"Write a garden caption"},{"inlineData":{"data":"media fixture"}}]}]}`,
			want:  []string{"Write a garden caption", "Use short labels\n\nAn earlier caption"},
			count: 3,
		},
		{
			name: "Gemini latest turn keeps model text and all user text parts", format: "gemini", protocol: "gemini",
			body:       `{"contents":[{"role":"user","parts":[{"text":"Old caption request"}]},{"role":"model","parts":[{"type":"annotation","text":"An earlier caption"}]},{"role":"user","parts":[{"type":"metadata","text":"Write a garden caption"},{"text":"Keep it short"}]}]}`,
			want:       []string{"Write a garden caption\n\nKeep it short", "An earlier caption"},
			count:      2,
			latestOnly: true,
		},
		{
			name: "Gemini ignores metadata outside protocol text parts", format: "gemini", protocol: "gemini",
			body: `{"contents":{"role":"user","text":"unrelated metadata"},"requests":{"extra":{"contents":[{"parts":[{"text":"another metadata entry"}]}]}}}`,
		},
		{
			name: "Responses normalizes text part labels and excludes media", format: "openai_responses", protocol: "openai_responses",
			body:  `{"input":[{"role":"assistant","content":[{"type":"  OUTPUT_TEXT  ","text":"An earlier caption"}]},{"role":"user","content":[{"type":"  INPUT_TEXT  ","text":"Write a garden caption"},{"type":" input_image ","text":"media metadata"}]}]}`,
			want:  []string{"Write a garden caption", "An earlier caption"},
			count: 2,
		},
		{
			name: "Responses uses the effective escaped input and text members", format: "openai_responses", protocol: "openai_responses",
			body: `{"instructions":"unused instructions","\u0069nstructions":{"text":"Use the current notes"},"input":"` + strings.Repeat("unused draft ", 48000) +
				`","\u0069nput":[{"role":"assistant","content":"A prior answer"},{"role":"tool","\u0072ole":"user","content":"unused content","content":[{"type":"input_image","\u0074ype":"input_text","text":"unused text","\u0074ext":"Review the garden plan"}]}]}`,
			want: []string{"Review the garden plan", "Use the current notes\n\nA prior answer"}, count: 3,
		},
		{
			name: "Chat latest turn selects the effective user and assistant content", format: "openai", path: "/v1/chat/completions", protocol: "openai_chat_completions",
			body: `{"messages":[{"role":"user","content":"unused draft"}],"messages":[{"role":"user","content":"Earlier user question"},{"role":"tool","role":"assistant","content":"unused answer","content":"Selected assistant reply"},{"role":"tool","role":"user","content":"New question"}]}`,
			want: []string{"New question", "Selected assistant reply"}, count: 2, latestOnly: true,
		},
		{
			name: "Gemini uses only effective parts and instructions", format: "gemini", protocol: "gemini",
			body: `{"systemInstruction":{"parts":[{"text":"unused instruction"}],"parts":[{"text":"Current instruction"}]},"contents":[{"parts":[{"text":"unused turn"}]}],"contents":[{"role":"model","role":"user","parts":[{"text":"unused part"}],"parts":[{"text":"unused caption","\u0074ext":"Current caption"}]}]}`,
			want: []string{"Current caption", "Current instruction"}, count: 2,
		},
		{
			name: "System One retains literal text labels", format: "task", path: "/v1/systemone", protocol: "typesafe_systemone",
			body:  `{"questions":{"rule":{"type":"noul","instructions":"data: compare catalog labels"}},"labels":"data: extension label","state":"data: current sample"}`,
			want:  []string{"data: current sample", "rule\n\ndata: compare catalog labels\n\nlabels\n\ndata: extension label"},
			count: 5,
		},
		{
			name: "System One excludes encoded attachments but keeps captions", format: "task", path: "/v1/systemone", protocol: "typesafe_systemone",
			body:  `{"questions":{"rule":{"type":"noul","instructions":"Review the caption"}},"assets":{"caption":"A garden scene","image":"DATA:image/png;base64,AA=="},"state":"Caption review"}`,
			want:  []string{"Caption review", "rule\n\nReview the caption\n\nassets\n\ncaption\n\nA garden scene\n\nimage"},
			count: 7,
		},
		{
			name: "System One keeps the effective question and state", format: "task", path: "/v1/systemone", protocol: "typesafe_systemone",
			body: `{"questions":{"label":{"instructions":"discarded question"},"\u006cabel":{"type":"noul","instructions":"unused instructions","instructions":"Compare the queue"}},"state":"unused state","\u0073tate":{"title":"new label"}}`,
			want: []string{"new label", "label\n\nCompare the queue\n\ntitle"}, count: 4,
		},
		{
			name: "media prompts use field order not JSON member order", format: "openai_image", protocol: "openai_images",
			body:  `{"request":{"lyrics":"ocean song"},"prompt":"draw a lighthouse","input":{"prompt":"draw a lighthouse","image_prompt":"HTTPS://example.invalid/reference.png","negative_prompt":"no fog"}}`,
			want:  []string{"ocean song", "no fog\n\ndraw a lighthouse"},
			count: 3,
		},
		{
			name: "reordered media prompts yield the same transcript", format: "openai_image", protocol: "openai_images",
			body:  `{"input":{"negative_prompt":"no fog","image_prompt":"HTTPS://example.invalid/reference.png","prompt":"draw a lighthouse"},"prompt":"draw a lighthouse","request":{"lyrics":"ocean song"}}`,
			want:  []string{"ocean song", "no fog\n\ndraw a lighthouse"},
			count: 3,
		},
		{
			name: "media review uses effective prompts and keeps a literal data label", format: "openai_image", protocol: "openai_images",
			body: `{"prompt":"an overwritten draft","\u0070rompt":"data: compare these captions","input":{"negative_prompt":"unused negative prompt","negative_prompt":"no fog","image_prompt":"DATA:image/png;base64,AA=="}}`,
			want: []string{"data: compare these captions", "no fog"}, count: 2,
		},
		{
			name: "embedding text batches retain repeats and literal URLs", format: "embedding", protocol: "openai_embeddings",
			body:  `{"input":["https://example.invalid/toc","https://example.invalid/toc","index entry"]}`,
			want:  []string{"index entry", "https://example.invalid/toc\n\nhttps://example.invalid/toc"},
			count: 3,
		},
		{
			name: "embedding token arrays are not interpreted as text", format: "embedding", protocol: "openai_embeddings",
			body: `{"input":[[1,2],[3,4]]}`,
		},
		{
			name: "speech prefers input and retains synthesis instructions", format: "openai_audio", path: "/v1/audio/speech", protocol: "openai_audio",
			body:  `{"input":"Read the label","text":"unused alias","prompt":"unused fallback","instructions":"Speak slowly"}`,
			want:  []string{"Read the label", "Speak slowly"},
			count: 2,
		},
		{
			name: "speech accepts an explicit text alias", format: "openai_audio", path: "/v1/audio/speech", protocol: "openai_audio",
			body:  `{"text":"Read the note","prompt":"unused fallback"}`,
			want:  []string{"Read the note"},
			count: 1,
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			input := PromptGuardInput{Format: fixture.format, Path: fixture.path, Body: []byte(fixture.body)}
			parts, count, complete := collectPromptGuardInput(t.Context(), input, fixture.latestOnly)
			require.True(t, complete)
			assert.Equal(t, fixture.protocol, input.protocol())
			assert.Equal(t, fixture.want, parts)
			assert.Equal(t, fixture.count, count)
		})
	}
}

func TestPromptGuardReportsAllPlannedUnicodeChunksOnEarlyBlock(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		assert.Equal(t, "/guard/v1/chat/completions", request.URL.Path)
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		assert.Contains(t, string(body), strings.Repeat("林", 128))
		assert.NotContains(t, string(body), "earlier message")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: PII"}}]}`)
	}))
	t.Cleanup(provider.Close)
	result := evaluatePromptGuard(t.Context(), promptGuardConfig{Mode: "blocking", Endpoints: []promptGuardEndpoint{{Name: "fixture", URL: provider.URL + "/guard/", URLMode: "base", InputLimit: 128}}},
		[]string{strings.Repeat("林", 129), "earlier message"}, nil, nil)
	assert.Equal(t, PromptGuardBlocked, result.Code)
	assert.Equal(t, 3, result.chunks)
	assert.EqualValues(t, 1, calls.Load())

	t.Run("saturated primary counts bulkhead and fails over", func(t *testing.T) {
		var backupCalls atomic.Int32
		backup := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			backupCalls.Add(1)
			_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
		}))
		t.Cleanup(backup.Close)
		primary := promptGuardEndpoint{Name: "primary", URL: provider.URL}
		target := primary.CompletionTarget()
		require.NotNil(t, target)
		for range 16 {
			release := acquirePromptGuardNode(target)
			require.NotNil(t, release)
			t.Cleanup(release)
		}
		before := PromptGuardRuntime(t.Context(), nil)
		result := evaluatePromptGuard(t.Context(), promptGuardConfig{Mode: "blocking", Endpoints: []promptGuardEndpoint{
			primary, {Name: "backup", URL: backup.URL},
		}}, []string{"review this fixture"}, nil, nil)
		assert.Empty(t, result.Code)
		assert.Equal(t, "backup", result.endpoint)
		assert.EqualValues(t, 1, backupCalls.Load())
		assert.EqualValues(t, 1, calls.Load(), "the saturated primary receives no additional request")
		after := PromptGuardRuntime(t.Context(), nil)
		assert.Equal(t, before.Bulkhead+1, after.Bulkhead)
		assert.Equal(t, before.Failovers+1, after.Failovers)
	})
}

func TestPromptGuardScansTheCompleteLongTranscriptBeforeAllowing(t *testing.T) {
	const chunkRunes = 50000
	const currentPrompt = "🌱 What should I plant next?"
	history := strings.Repeat("树", chunkRunes-1)
	previousAnswer := strings.Repeat("土", chunkRunes-1) + " last"
	body, err := common.Marshal(map[string]any{"input": []map[string]string{
		{"role": "user", "content": history},
		{"role": "assistant", "content": previousAnswer},
		{"role": "user", "content": currentPrompt},
	}})
	require.NoError(t, err)
	body = append([]byte(`{"input":"an earlier draft",`), body[1:]...)
	joinedHistory := []rune(history + "\n\n" + previousAnswer)
	want := []string{currentPrompt, string(joinedHistory[:chunkRunes]), string(joinedHistory[chunkRunes : 2*chunkRunes]), string(joinedHistory[2*chunkRunes:])}
	for _, fixture := range []struct {
		name        string
		lastVerdict string
		code        string
		completed   int
	}{
		{"allow after all chunks", "Safety: Safe\nCategories: None", "", len(want)},
		{"block on the last chunk", "Safety: Unsafe\nCategories: PII", PromptGuardBlocked, len(want)},
		{"fail closed on a malformed last verdict", "not a verdict", PromptGuardInvalid, len(want) - 1},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var calls atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				index := int(calls.Add(1)) - 1
				data, err := io.ReadAll(request.Body)
				if !assert.NoError(t, err) || !assert.Less(t, index, len(want)) {
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				actual := gjson.GetBytes(data, "messages.0.content").Str
				assert.True(t, actual == want[index], "unexpected contents or Unicode boundary in chunk %d", index+1)
				verdict := "Safety: Safe\nCategories: None"
				if index == len(want)-1 {
					verdict = fixture.lastVerdict
				}
				result, err := common.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": verdict}}}})
				if assert.NoError(t, err) {
					_, _ = writer.Write(result)
				}
			}))
			t.Cleanup(provider.Close)
			settings, err := common.Marshal(promptGuardConfig{Mode: "blocking", Endpoints: []promptGuardEndpoint{{Name: "local", URL: provider.URL, InputLimit: chunkRunes, TimeoutMS: 10000}}})
			require.NoError(t, err)
			instance := request_plugin_setting.Instance{ID: model.SitePromptGuardInstanceID, Enabled: true, Global: true, Config: settings}
			outcome := StartSitePromptGuard(WithIsolatedModerationKeyPool(t.Context()), &instance, PromptGuardInput{
				ModerationAuditRequest: ModerationAuditRequest{UserID: 1, Stage: "ingress"}, Format: "openai_responses", Path: "/v1/responses", Body: body,
			})
			require.NotNil(t, outcome)
			result := <-outcome
			assert.Equal(t, fixture.code, result.Code)
			assert.EqualValues(t, len(want), calls.Load())
			assert.Equal(t, len(want), result.chunks)
			assert.Equal(t, fixture.completed, result.completedChunks)
		})
	}
}

func TestPromptGuardAuditIssuesDescribeOnlyCompletedScannerVerdicts(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		third     string
		thirdBody string
		code      string
		want      []string
	}{
		{name: "unknown unsafe category blocks only that finding", third: "Safety: Unsafe\nCategories: fixture-private-output, FIXTURE PRIVATE OUTPUT", code: PromptGuardBlocked, want: []string{"violent:warn", "pii:allow", "unknown_unsafe:block"}},
		{name: "a disabled unsafe category warns without blocking", third: "Safety: Unsafe\nCategories: Violence", want: []string{"violent:warn", "pii:allow"}},
		{name: "unsafe without categories records the fallback", third: "Safety: Unsafe\nCategories: None", code: PromptGuardBlocked, want: []string{"violent:warn", "pii:allow", "unknown_unsafe:block"}},
		{name: "an invalid final chunk is not presented as a completed verdict", third: "Safety: Unsafe", code: PromptGuardInvalid},
		{name: "choices must be an array", thirdBody: `{"choices":{"0":{"message":{"content":"Safety: Safe\nCategories: None"}}}}`, code: PromptGuardInvalid},
		{name: "a malformed additional choice invalidates the envelope", thirdBody: `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}},false]}`, code: PromptGuardInvalid},
		{name: "structured verdict text parts remain supported", thirdBody: `{"choices":[{"message":{"content":[{"type":"text","text":"Safety: Safe"},{"type":"text","text":"Categories: None"}]}}]}`, want: []string{"violent:warn", "pii:allow"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, err := io.ReadAll(request.Body)
				assert.NoError(t, err)
				calls.Add(1)
				var verdict string
				switch gjson.GetBytes(body, "messages.0.content").Str {
				case "latest user text":
					verdict = "Safety: Safe\nCategories: PII"
				case "previous output":
					verdict = "Safety: Unsafe\nCategories: Violent"
				case "earlier text":
					if scenario.thirdBody != "" {
						_, _ = io.WriteString(writer, scenario.thirdBody)
						return
					}
					verdict = scenario.third
				}
				encoded, err := common.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": verdict}}}})
				assert.NoError(t, err)
				_, _ = writer.Write(encoded)
			}))
			t.Cleanup(provider.Close)
			result := evaluatePromptGuard(t.Context(), promptGuardConfig{Mode: "blocking", Categories: []string{"pii"}, Endpoints: []promptGuardEndpoint{{Name: "fixture", URL: provider.URL}}},
				[]string{"latest user text", "previous output", "earlier text"}, nil, nil)
			assert.Equal(t, scenario.code, result.Code)
			assert.EqualValues(t, 3, calls.Load())
			audit := &ModerationAudit{event: model.ContentModerationAudit{Engine: PromptGuardEngine}}
			require.True(t, audit.setPromptGuardResult(result))
			issues := PromptGuardAuditIssues(audit.event)
			if scenario.want == nil {
				assert.Nil(t, issues)
				assert.Equal(t, model.ModerationAuditFailure, audit.event.Decision)
				return
			}
			require.NotNil(t, issues)
			var actual []string
			for _, issue := range *issues {
				actual = append(actual, issue.ScannerID+":"+issue.Action)
				assert.Len(t, issue.EvidenceHash, 64)
				switch issue.ScannerID {
				case "violent":
					assert.Equal(t, "disabled", issue.Status)
					assert.Nil(t, issue.Score)
				case "pii":
					assert.Equal(t, "matched", issue.Status)
					require.NotNil(t, issue.Score)
					assert.Zero(t, *issue.Score)
				case "unknown_unsafe":
					assert.Equal(t, "unknown", issue.Status)
					assert.True(t, issue.Category == "unknown_unsafe" || strings.HasPrefix(issue.Category, "unknown:"))
				}
			}
			assert.Equal(t, scenario.want, actual)
			serialized, err := common.Marshal(issues)
			require.NoError(t, err)
			assert.NotContains(t, string(serialized), "fixture-private-output")
			assert.NotContains(t, audit.event.GuardCategoryFacts, "fixture-private-output")
		})
	}
}

func TestPromptGuardNodeKeysAreEncryptedAndCannotFollowAnEndpointChange(t *testing.T) {
	const instanceID = "guard-config-fixture"
	const plaintext = "fixture-node-credential"
	const source = `{"promptGuardEndpoints":[{"name":"fixture node","url":"https://review.example.invalid/v1/chat/completions","key":"` + plaintext + `"}]}`
	stored, err := ProtectPromptGuardKeys([]byte(source), nil, instanceID, true)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), plaintext)
	public, err := PromptGuardConfigForConsole(stored)
	require.NoError(t, err)
	assert.Contains(t, string(public), `[stored key]`)
	assert.NotContains(t, string(public), "guard-key:v1:")
	assert.NotContains(t, string(public), plaintext)
	updated, err := ProtectPromptGuardKeys(public, stored, instanceID, true)
	require.NoError(t, err)
	assert.JSONEq(t, string(stored), string(updated), "saving an unchanged node retains its encrypted key")
	explicitEndpoint := strings.Replace(string(public), `"key":"[stored key]"`, `"key":"[stored key]","urlMode":"endpoint"`, 1)
	updated, err = ProtectPromptGuardKeys([]byte(explicitEndpoint), stored, instanceID, true)
	require.NoError(t, err, "adding the legacy default does not require a new key")
	var parsed promptGuardConfig
	require.NoError(t, common.Unmarshal(updated, &parsed))
	require.Len(t, parsed.Endpoints, 1)
	resolved, err := openPromptGuardKey(instanceID, parsed.Endpoints[0])
	require.NoError(t, err)
	assert.Equal(t, plaintext, resolved)
	resolved, err = openPromptGuardKey("another-instance", parsed.Endpoints[0])
	require.Error(t, err)
	assert.Empty(t, resolved)
	changed := strings.Replace(string(public), "review.example.invalid", "different.example.invalid", 1)
	_, err = ProtectPromptGuardKeys([]byte(changed), stored, instanceID, false)
	require.Error(t, err, "getting a stored key for a new destination is not allowed")
	changedMode := strings.Replace(explicitEndpoint, `"urlMode":"endpoint"`, `"urlMode":"base"`, 1)
	_, err = ProtectPromptGuardKeys([]byte(changedMode), stored, instanceID, true)
	require.Error(t, err, "changing how the address resolves requires a new key")
	cleared := strings.Replace(string(public), `"key":"[stored key]"`, `"key":"[stored key]","clearKey":true`, 1)
	updated, err = ProtectPromptGuardKeys([]byte(cleared), stored, instanceID, true)
	require.NoError(t, err)
	assert.NotContains(t, string(updated), "guard-key:v1:")
	t.Run("node probe uses the saved credential without exposing it", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			assert.Equal(t, "Bearer "+plaintext, request.Header.Get("Authorization"))
			_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
		}))
		t.Cleanup(server.Close)
		testConfig := strings.Replace(source, "https://review.example.invalid", server.URL, 1)
		encrypted, err := ProtectPromptGuardKeys([]byte(testConfig), nil, instanceID, true)
		require.NoError(t, err)
		instance := request_plugin_setting.Instance{ID: instanceID, Plugin: "content-moderation", Config: encrypted}
		result, matched := ProbePromptGuardEndpoint(t.Context(), instance, "fixture node")
		require.True(t, matched)
		assert.Equal(t, "ok", result.Status)
		assert.True(t, result.TokenApplied)
		assert.Equal(t, "sample", result.ProbeMethod)
		assert.Equal(t, http.StatusOK, result.HTTPStatus)
		assert.False(t, result.Retryable)
		assert.EqualValues(t, 1, result.Calls)
		raw, err := common.Marshal(result)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), plaintext)
		assert.Equal(t, "ok", PromptGuardEndpointHealth(instance)[0].Status)
		other := instance
		other.ID = "another-guard-config-fixture"
		otherHealth := PromptGuardEndpointHealth(other)[0]
		assert.Equal(t, "invalid_key", otherHealth.Status)
		assert.Zero(t, otherHealth.Calls, "a different instance cannot reuse the endpoint's health history")
		instance.Config, err = ProtectPromptGuardKeys([]byte(strings.Replace(testConfig, plaintext, "replacement-fixture-key", 1)), encrypted, instanceID, true)
		require.NoError(t, err)
		assert.Equal(t, "not_checked", PromptGuardEndpointHealth(instance)[0].Status)
		_, matched = ProbePromptGuardEndpoint(t.Context(), instance, "unknown fixture node")
		assert.False(t, matched)
	})
}

func TestPromptGuardSkipsAsyncAdmissionUntilAnEndpointCanScan(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.Option{}, &model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}, &model.PromptGuardQueueGate{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	previousSecret, previousClient, previousRedis := common.CryptoSecret, common.RDB, common.RedisEnabled
	previousRisk, previousOptions := model.ActiveModerationRiskControl().Err() == nil, common.OptionMap
	const originalSecret = "isolated-prompt-guard-encryption-key"
	common.CryptoSecret, common.OptionMap = originalSecret, map[string]string{}
	cache := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: cache.Addr()})
	common.RDB, common.RedisEnabled = client, true
	t.Cleanup(func() {
		common.CryptoSecret, common.RDB, common.OptionMap = previousSecret, previousClient, previousOptions
		common.RedisEnabled = previousRedis
		assert.NoError(t, client.Close())
	})
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.Background()
		require.NoError(t, database.Where(&model.Option{Key: model.SitePromptGuardOption}).Delete(&model.Option{}).Error)
		current, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, current, previousRisk)
		require.NoError(t, err)
	})
	const guardKey = "fixture-stored-scanner-credential"
	var calls atomic.Int32
	scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.URL.Path == "/primary" {
			assert.Equal(t, "Bearer "+guardKey, request.Header.Get("Authorization"))
		} else {
			assert.Equal(t, "/backup", request.URL.Path)
			assert.Empty(t, request.Header.Get("Authorization"), "a fallback must not inherit another endpoint's credential")
		}
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
	}))
	t.Cleanup(scanner.Close)
	save := func(mode string, backup bool) request_plugin_setting.Instance {
		raw, err := common.Marshal(promptGuardConfig{Mode: mode, RecordPass: true, Endpoints: []promptGuardEndpoint{
			{Name: "primary", URL: scanner.URL + "/primary", Key: guardKey},
			{Name: "backup", URL: scanner.URL + "/backup", Enabled: new(backup)},
		}})
		require.NoError(t, err)
		common.CryptoSecret = originalSecret
		protected, err := ProtectPromptGuardKeys(raw, nil, model.SitePromptGuardInstanceID, true)
		require.NoError(t, err)
		policy := model.SitePromptGuardPolicy{AllGroups: true, Config: protected}
		version, err = model.SaveSitePromptGuard(t.Context(), version, policy)
		require.NoError(t, err)
		instance, ok := model.ActiveSitePromptGuard()
		require.True(t, ok)
		return instance
	}
	lifecycle := usePromptGuardSubmissionFixture(t)
	waitForAdmission := func() {
		require.Eventually(t, func() bool {
			status := lifecycle.submissions.status()
			return status.Active+status.Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
	}
	t.Cleanup(waitForAdmission)
	input := PromptGuardInput{ModerationAuditRequest: ModerationAuditRequest{Stage: "ingress", UserID: 17, Group: "default", Endpoint: "/v1/responses"},
		Format: "openai_responses", Path: "/v1/responses", Body: []byte(`{"input":"Synthetic node readiness fixture"}`)}
	async := save("async_audit", false)
	probed, found := ProbePromptGuardEndpoint(t.Context(), async, "primary")
	require.True(t, found)
	require.True(t, probed.OK)
	require.EqualValues(t, 1, calls.Load())
	common.CryptoSecret = "rotated-prompt-guard-encryption-key"
	health := PromptGuardEndpointHealth(async)
	require.Len(t, health, 2)
	assert.Equal(t, "invalid_key", health[0].Status)
	assert.Zero(t, health[0].HTTPStatus, "a prior successful probe no longer proves the stored key can be used")
	assert.False(t, health[1].Enabled)
	encoded, err := common.Marshal(health)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), guardKey)
	assert.NotContains(t, string(encoded), promptGuardCipherPrefix)
	before := PromptGuardRuntime(t.Context(), nil)
	assert.Equal(t, "no_healthy_endpoint", before.HealthReason)
	const requestID = "no-dispatchable-guard-endpoint"
	ctx := context.WithValue(t.Context(), common.RequestIdKey, requestID)
	require.Nil(t, StartSitePromptGuard(ctx, &async, input))
	waitForAdmission()
	stats := PromptGuardRuntime(t.Context(), nil)
	assert.Equal(t, before.DroppedTotal+1, stats.DroppedTotal)
	assert.Equal(t, before.EnqueuedTotal, stats.EnqueuedTotal)
	assert.Equal(t, "no_enabled_endpoint", stats.LastErrorCode)
	jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: requestID, Limit: 2})
	require.NoError(t, err)
	assert.Empty(t, jobs, "an unscannable input does not create a durable job")
	assert.Empty(t, cache.Keys(), "an unscannable input does not stage its encrypted prompt")
	assert.EqualValues(t, 1, calls.Load())

	blocking := save("blocking", true)
	common.CryptoSecret = "rotated-prompt-guard-encryption-key"
	result := StartSitePromptGuard(t.Context(), &blocking, input)
	require.NotNil(t, result)
	assert.Empty(t, (<-result).Code, "a valid backup remains usable when the first node loses its key")
	assert.EqualValues(t, 2, calls.Load())
	blocking = save("blocking", false)
	common.CryptoSecret = "rotated-prompt-guard-encryption-key"
	result = StartSitePromptGuard(t.Context(), &blocking, input)
	require.NotNil(t, result)
	assert.Equal(t, PromptGuardUnavailable, (<-result).Code)
	assert.EqualValues(t, 2, calls.Load())

	async = save("async_audit", true)
	common.CryptoSecret = "rotated-prompt-guard-encryption-key"
	const backupRequestID = "dispatchable-guard-backup"
	ctx = context.WithValue(t.Context(), common.RequestIdKey, backupRequestID)
	require.Nil(t, StartSitePromptGuard(ctx, &async, input))
	waitForAdmission()
	require.True(t, processDurablePromptGuard(t.Context(), client, async))
	audits, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: backupRequestID, Limit: 2})
	require.NoError(t, err)
	require.Len(t, audits, 1)
	assert.Equal(t, model.ModerationAuditPass, audits[0].Decision)
	assert.Equal(t, "backup", audits[0].GuardEndpoint)
	assert.EqualValues(t, 3, calls.Load())
	assert.Empty(t, cache.Keys(), "the processed backup job clears its staged prompt")
}

func TestSitePromptGuardQueuedJobsUseTheCurrentAuthorizedPolicy(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.Option{}, &model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}, &model.PromptGuardQueueGate{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	previousOptionMap := common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() { common.OptionMap = previousOptionMap })
	previousClient, previousRedis := common.RDB, common.RedisEnabled
	previousRisk := model.ActiveModerationRiskControl().Err() == nil
	client := useDedicatedModerationRedis(t, os.Getenv("TEST_SITE_PROMPT_GUARD_REDIS_ADDR"))
	keys, err := client.DBSize(t.Context()).Result()
	require.NoError(t, err)
	require.Zero(t, keys, "the isolated Redis fixture starts empty")
	common.RDB, common.RedisEnabled = nil, false
	t.Cleanup(func() {
		ctx := context.Background()
		require.NoError(t, database.Where(&model.Option{Key: model.SitePromptGuardOption}).Delete(&model.Option{}).Error)
		version, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		common.RDB, common.RedisEnabled = previousClient, previousRedis
	})
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	usePromptGuardSubmissionFixture(t)
	type scan struct{ Path, Text string }
	scans := make(chan scan, 16)
	type blockedScan struct{ entered, cancelled, release chan struct{} }
	var blockNext atomic.Pointer[blockedScan]
	scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		scans <- scan{Path: request.URL.Path, Text: gjson.GetBytes(body, "messages.0.content").Str}
		if blocked := blockNext.Swap(nil); blocked != nil {
			close(blocked.entered)
			select {
			case <-request.Context().Done():
				close(blocked.cancelled)
				return
			case <-blocked.release:
			}
		}
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`)
	}))
	t.Cleanup(scanner.Close)
	save := func(policy promptGuardConfig, group string) request_plugin_setting.Instance {
		for index := range policy.Endpoints {
			policy.Endpoints[index].URL = scanner.URL + "/" + policy.Endpoints[index].Name
		}
		raw, err := common.Marshal(policy)
		require.NoError(t, err)
		site := model.SitePromptGuardPolicy{AllGroups: group == "", Config: raw}
		if group != "" {
			site.Groups = []string{group}
		}
		version, err = model.SaveSitePromptGuard(t.Context(), version, site)
		require.NoError(t, err)
		active, ok := model.ActiveSitePromptGuard()
		require.True(t, ok)
		return active
	}
	const originalGroup = "reviewers"
	const originalText = "Synthetic moderation fixture. "
	const legacyCanary = "AUDIT_CANARY_fixture-id"
	text := legacyCanary + " " + strings.TrimSpace(strings.Repeat(originalText, 6))
	body, err := common.Marshal(map[string]string{"input": text})
	require.NoError(t, err)
	queue := func(instance request_plugin_setting.Instance, id, group string) model.PromptGuardJob {
		ctx := context.WithValue(t.Context(), common.RequestIdKey, id)
		input := PromptGuardInput{ModerationAuditRequest: ModerationAuditRequest{Stage: "ingress", UserID: 71, Group: group, Endpoint: "/v1/responses"},
			Format: "openai_responses", Path: "/v1/responses", Body: body}
		require.Nil(t, StartSitePromptGuard(ctx, &instance, input))
		var admitted model.PromptGuardJob
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			jobs, _, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{RequestID: id, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) && assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State) {
				admitted = jobs[0]
			}
		}, 5*time.Second, 10*time.Millisecond)
		return admitted
	}
	assertRemoved := func(t *testing.T, job model.PromptGuardJob) {
		t.Helper()
		remaining, err := client.Exists(t.Context(), promptGuardPayloadKey(job.Ref()), promptGuardAdmissionKey(job.Ref())).Result()
		require.NoError(t, err)
		assert.Zero(t, remaining, "no transient prompt or authorization stays after completion")
	}
	t.Run("instance jobs recheck the admitted route and current policy", func(t *testing.T) {
		previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
		require.NoError(t, err)
		t.Cleanup(func() {
			ctx := context.Background()
			current, err := model.ReadRequestPluginConfigVersion(ctx)
			require.NoError(t, err)
			var restoreErr error
			version, restoreErr = model.SaveRequestPluginConfig(ctx, current, string(previousInstances))
			require.NoError(t, restoreErr)
		})
		const instanceID, requestedModel = "legacy-channel-guard", "fixture-model"
		channel := model.Channel{Name: "Guard fixture", Key: "local-fixture"}
		channel.SetSetting(dto.ChannelSettings{RequestPlugins: []string{instanceID}})
		require.NoError(t, database.Create(&channel).Error)
		plugin, ok := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, ok)
		saveInstance := func(categories, models []string, endpoints ...string) request_plugin_setting.Instance {
			policy := promptGuardConfig{Mode: "async_audit", Categories: categories}
			for _, endpoint := range endpoints {
				policy.Endpoints = append(policy.Endpoints, promptGuardEndpoint{Name: endpoint, URL: scanner.URL + "/" + endpoint, InputLimit: 128})
			}
			raw, err := common.Marshal(policy)
			require.NoError(t, err)
			instance := request_plugin_setting.Instance{ID: instanceID, Name: "Channel review", Plugin: "content-moderation", Enabled: true, Config: raw, Models: models}
			encoded, err := common.Marshal([]request_plugin_setting.Instance{instance})
			require.NoError(t, err)
			version, err = model.SaveRequestPluginConfig(t.Context(), version, string(encoded))
			require.NoError(t, err)
			return instance
		}
		queueInstance := func(instance request_plugin_setting.Instance, id string) model.PromptGuardJob {
			ctx := context.WithValue(t.Context(), common.RequestIdKey, id)
			input := PromptGuardInput{ModerationAuditRequest: ModerationAuditRequest{Stage: "ingress", UserID: 71, Group: originalGroup,
				ChannelID: channel.Id, Model: requestedModel, Endpoint: "/v1/responses"}, Format: "openai_responses", Path: "/v1/responses", Body: body}
			require.Nil(t, StartPromptGuard(ctx, plugin, &instance, input))
			var admitted model.PromptGuardJob
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				jobs, _, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{RequestID: id, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, jobs, 1) && assert.Equal(probe, model.PromptGuardJobQueued, jobs[0].State) {
					admitted = jobs[0]
				}
			}, 5*time.Second, 10*time.Millisecond)
			return admitted
		}
		assertSkipped := func(job model.PromptGuardJob) {
			t.Helper()
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: job.RequestID, Limit: 1})
			require.NoError(t, err)
			require.Len(t, jobs, 1)
			assert.Equal(t, model.PromptGuardJobFailed, jobs[0].State)
			assert.Equal(t, "settings_changed", jobs[0].LastErrorCode)
			assert.Zero(t, jobs[0].AuditID)
			assert.Empty(t, scans, "no more text may be dispatched without authorization")
			assertRemoved(t, job)
		}
		bindChannel := func(bind bool) {
			t.Helper()
			settings := dto.ChannelSettings{}
			if bind {
				settings.RequestPlugins = []string{instanceID}
			}
			channel.SetSetting(settings)
			require.NoError(t, database.Model(&channel).Update("setting", channel.Setting).Error)
		}
		old := saveInstance([]string{"pii"}, []string{requestedModel}, "old-channel-target")
		queued := queueInstance(old, "channel-policy-changed")
		current := saveInstance([]string{"violent"}, []string{requestedModel}, "new-channel-target", "old-channel-target")
		require.True(t, processDurablePromptGuard(t.Context(), client, old), "the worker should use the current authorized settings")
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: queued.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1, "the permitted policy change must not lose queued evidence")
		assert.Equal(t, model.ModerationAuditHit, rows[0].Decision)
		assert.Equal(t, version, rows[0].GuardConfigVersion)
		require.Len(t, scans, 1)
		assert.Equal(t, scan{Path: "/old-channel-target", Text: text[:128]}, <-scans)
		assertRemoved(t, queued)

		orphan := queueInstance(current, "channel-scope-proof-missing")
		require.NoError(t, client.Del(t.Context(), promptGuardAdmissionKey(orphan.Ref())).Err())
		require.True(t, processDurablePromptGuard(t.Context(), client, current))
		assertSkipped(orphan)

		excluded := queueInstance(current, "channel-model-no-longer-in-scope")
		saveInstance([]string{"violent"}, []string{"different-model"}, "old-channel-target")
		require.True(t, processDurablePromptGuard(t.Context(), client, current))
		assertSkipped(excluded)
		current = saveInstance([]string{"pii"}, []string{requestedModel}, "old-channel-target")

		unbound := queueInstance(current, "channel-unbound-before-claim")
		bindChannel(false)
		require.True(t, processDurablePromptGuard(t.Context(), client, current))
		assertSkipped(unbound)

		bindChannel(true)
		pending := queueInstance(current, "channel-unbound-during-first-chunk")
		blocked := &blockedScan{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
		blockNext.Store(blocked)
		finished := make(chan bool, 1)
		work, stop := context.WithCancel(t.Context())
		workerDone := make(chan struct{})
		t.Cleanup(func() { stop(); <-workerDone })
		go func() {
			defer close(workerDone)
			finished <- processDurablePromptGuard(work, client, current)
		}()
		select {
		case <-blocked.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the first authorized chunk did not arrive")
		}
		require.Len(t, scans, 1)
		assert.Equal(t, scan{Path: "/old-channel-target", Text: text[:128]}, <-scans)
		bindChannel(false)
		close(blocked.release)
		select {
		case claimed := <-finished:
			assert.True(t, claimed)
		case <-time.After(5 * time.Second):
			t.Fatal("the revoked worker did not finish")
		}
		assertSkipped(pending)
	})

	old := save(promptGuardConfig{Mode: "async_audit", Categories: []string{"pii"}, KeepExcerpt: true, Endpoints: []promptGuardEndpoint{{Name: "original"}, {Name: "retained"}}}, originalGroup)
	queued := queue(old, "revised-site-job", originalGroup)
	require.NotEmpty(t, queued.InputExcerpt)
	assert.Equal(t, version, queued.ConfigVersion)
	save(promptGuardConfig{Mode: "async_audit", Categories: []string{"violent"}, Endpoints: []promptGuardEndpoint{{Name: "new"}, {Name: "retained", InputLimit: 128}}}, originalGroup)
	require.True(t, processDurablePromptGuard(t.Context(), client, old), "claim uses the active policy even if the scheduler passed the prior instance")
	rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: queued.RequestID, Limit: 1})
	require.NoError(t, err)
	require.Len(t, rows, 1, "changing an authorized scanner policy must not discard a queued job")
	assert.Equal(t, model.ModerationAuditHit, rows[0].Decision)
	assert.Equal(t, "retained", rows[0].GuardEndpoint)
	assert.Equal(t, version, rows[0].GuardConfigVersion)
	assert.Empty(t, rows[0].InputExcerpt, "the new policy switched previews off")
	require.Len(t, scans, 1)
	assert.Equal(t, scan{Path: "/retained", Text: text[:128]}, <-scans, "only the retained destination may see the new-size chunk")
	jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: queued.RequestID, Limit: 1})
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, model.PromptGuardJobDone, jobs[0].State)
	assert.Equal(t, queued.ConfigVersion, jobs[0].ConfigVersion, "the job keeps its original admission version")
	assert.Empty(t, jobs[0].InputExcerpt, "the completed job must respect the new policy's disabled preview")
	assertRemoved(t, queued)

	t.Run("queued legacy previews are rebuilt before publishing the result", func(t *testing.T) {
		policy := save(promptGuardConfig{Mode: "async_audit", KeepExcerpt: true, Endpoints: []promptGuardEndpoint{{Name: "retained"}}}, originalGroup)
		queued := queue(policy, "legacy-preview-queued", originalGroup)
		require.NotEmpty(t, queued.InputExcerpt)
		assert.NotContains(t, queued.InputExcerpt, legacyCanary)
		require.NoError(t, database.Model(&model.PromptGuardJob{ID: queued.ID}).Update("input_excerpt", legacyCanary+"…").Error)
		require.True(t, processDurablePromptGuard(t.Context(), client, policy))
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: queued.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, queued.InputExcerpt, rows[0].InputExcerpt)
		fullPrompt, err := ReadPromptGuardAuditInput(t.Context(), rows[0].ID)
		require.NoError(t, err)
		assert.Equal(t, text, fullPrompt)
		jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: queued.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		assert.Equal(t, queued.InputExcerpt, jobs[0].InputExcerpt)
		require.Len(t, scans, 1)
		assert.Equal(t, scan{Path: "/retained", Text: text}, <-scans)
		assertRemoved(t, queued)
	})

	for _, fixture := range []struct {
		name, group, narrowed, nextEndpoint, nextModel string
		legacy, tamper                                 bool
	}{
		{name: "out-of-scope group cannot match its clipped display label", group: strings.Repeat("g", 64) + "-original", narrowed: strings.Repeat("g", 64), nextEndpoint: "retained"},
		{name: "no originally authorized destination remains", group: originalGroup, narrowed: originalGroup, nextEndpoint: "new"},
		{name: "a different model at the same URL is a new destination", group: originalGroup, narrowed: originalGroup, nextEndpoint: "retained", nextModel: "different-target"},
		{name: "old jobs without admission metadata cannot change policy", group: originalGroup, narrowed: originalGroup, nextEndpoint: "retained", legacy: true},
		{name: "modified authorization does not permit redispatch", group: originalGroup, narrowed: originalGroup, nextEndpoint: "retained", tamper: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			original := save(promptGuardConfig{Mode: "async_audit", Endpoints: []promptGuardEndpoint{{Name: "retained"}}}, fixture.group)
			job := queue(original, fixture.name, fixture.group)
			key := promptGuardAdmissionKey(job.Ref())
			if fixture.legacy {
				require.NoError(t, client.Del(t.Context(), key).Err())
			}
			if fixture.tamper {
				sealed, err := client.Get(t.Context(), key).Bytes()
				require.NoError(t, err)
				require.NotEmpty(t, sealed)
				sealed[len(sealed)-1] ^= 1
				require.NoError(t, client.Set(t.Context(), key, sealed, time.Until(time.Unix(job.PayloadExpiresAt, 0))).Err())
			}
			current := save(promptGuardConfig{Mode: "async_audit", RecordPass: true, Endpoints: []promptGuardEndpoint{{Name: fixture.nextEndpoint, Model: fixture.nextModel}}}, fixture.narrowed)
			require.True(t, processDurablePromptGuard(t.Context(), client, current))
			jobs, _, err := model.ListPromptGuardJobs(t.Context(), model.PromptGuardJobFilter{RequestID: job.RequestID, Limit: 1})
			require.NoError(t, err)
			require.Len(t, jobs, 1)
			assert.Equal(t, model.PromptGuardJobFailed, jobs[0].State)
			assert.Equal(t, "settings_changed", jobs[0].LastErrorCode)
			assert.Zero(t, jobs[0].AuditID)
			assert.Empty(t, scans)
			assertRemoved(t, job)
		})
	}

	t.Run("old jobs still process under unchanged policy", func(t *testing.T) {
		instance := save(promptGuardConfig{Mode: "async_audit", Endpoints: []promptGuardEndpoint{{Name: "retained"}}}, originalGroup)
		job := queue(instance, "old-site-job", originalGroup)
		require.NoError(t, client.Del(t.Context(), promptGuardAdmissionKey(job.Ref())).Err())
		require.True(t, processDurablePromptGuard(t.Context(), client, instance))
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: job.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, model.ModerationAuditHit, rows[0].Decision)
		require.Len(t, scans, 1)
		<-scans
		assertRemoved(t, job)
	})

	t.Run("pause cancels an active scan and preserves encrypted work for lease recovery", func(t *testing.T) {
		ctx := t.Context()
		instance := save(promptGuardConfig{Mode: "async_audit", Endpoints: []promptGuardEndpoint{{Name: "retained", TimeoutMS: 15000}}}, originalGroup)
		job := queue(instance, "paused-site-job", originalGroup)
		gate := model.ActiveSitePromptGuardActivation().GuardControl
		blocked := &blockedScan{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
		blockNext.Store(blocked)
		finished := make(chan bool, 1)
		done := make(chan struct{})
		work, stop := context.WithCancel(ctx)
		t.Cleanup(func() { stop(); close(blocked.release); <-done })
		go func() {
			defer close(done)
			finished <- processDurablePromptGuard(work, client, instance)
		}()
		select {
		case <-blocked.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("claimed job did not reach the scanner")
		}
		var err error
		version, err = model.SaveModerationRiskControl(ctx, version, false)
		require.NoError(t, err)
		version, err = model.SaveModerationRiskControl(ctx, version, true)
		require.NoError(t, err)
		assert.ErrorIs(t, gate.Err(), context.Canceled)
		select {
		case <-blocked.cancelled:
		case <-time.After(5 * time.Second):
			t.Fatal("the paused lease's scanner request was not cancelled")
		}
		select {
		case claimed := <-finished:
			require.True(t, claimed)
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled worker did not return")
		}
		require.Len(t, scans, 1)
		<-scans
		pending, _, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{RequestID: job.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, pending, 1)
		assert.Equal(t, model.PromptGuardJobProcessing, pending[0].State)
		assert.Zero(t, pending[0].AuditID)
		require.EqualValues(t, 2, client.Exists(ctx, promptGuardPayloadKey(job.Ref()), promptGuardAdmissionKey(job.Ref())).Val())
		recoveredAt := time.Unix(pending[0].StartedAt, 0).Add(promptGuardJobLease + time.Second)
		recovered, err := model.ReclaimPromptGuardJobs(ctx, recoveredAt, promptGuardStagingTimeout)
		require.NoError(t, err)
		require.Len(t, recovered, 1)
		assert.Equal(t, model.PromptGuardJobRetry, recovered[0].State)
		claim, err := model.ClaimPromptGuardJob(ctx, instance.ID, recoveredAt, promptGuardJobLease)
		require.NoError(t, err)
		require.NotNil(t, claim)
		processPromptGuardClaim(ctx, client, instance, claim, model.ActiveSitePromptGuardActivation())
		completed, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: job.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, completed, 1)
		assert.Equal(t, model.ModerationAuditHit, completed[0].Decision)
		assert.Equal(t, version, completed[0].GuardConfigVersion)
		require.Len(t, scans, 1)
		<-scans
		assertRemoved(t, job)
	})
	t.Run("the scheduler completes a job with no general Redis client", func(t *testing.T) {
		instance := save(promptGuardConfig{Mode: "async_audit", Endpoints: []promptGuardEndpoint{{Name: "audit-only"}}}, originalGroup)
		job := queue(instance, "dedicated-redis-scheduled-job", originalGroup)
		assert.Nil(t, common.RDB)
		assert.False(t, common.RedisEnabled)
		var workers sync.WaitGroup
		require.True(t, schedulePromptGuardJobs(t.Context(), &workers, time.Now()))
		workers.Wait()
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: job.RequestID, Limit: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, model.ModerationAuditHit, rows[0].Decision)
		assert.Equal(t, "audit-only", rows[0].GuardEndpoint)
		assert.Equal(t, "ok", PromptGuardRuntime(t.Context(), nil).Redis)
		require.Len(t, scans, 1)
		assert.Equal(t, scan{Path: "/audit-only", Text: text}, <-scans)
		assertRemoved(t, job)
	})
}

func TestPromptGuardDraftProbeChecksModelDiscoveryAndKeepsSavedCredentialsBound(t *testing.T) {
	for _, scenario := range []struct {
		name                    string
		status                  int
		body, method, errorCode string
		address, servedPrefix   string
		urlMode                 string
		calls                   uint64
		retryable               bool
	}{
		{name: "listed model at a root v1 Base URL needs no sample", status: 200, body: `{"data":[{"id":"draft-scanner"}]}`, method: "models", calls: 1, address: "/v1/", urlMode: "base"},
		{name: "unlisted model uses an authenticated sample", status: 200, body: `{"data":[{"id":"another-model"}]}`, method: "sample", calls: 2},
		{name: "unsupported listing at a prefixed Base URL uses the matching sample", status: 404, method: "sample", calls: 2, address: "/guard/", servedPrefix: "/guard", urlMode: "base"},
		{name: "authentication failure does not call the sample", status: 401, method: "models", calls: 1, errorCode: "authentication_failed"},
		{name: "rate limit is retryable but does not call the sample", status: 429, method: "models", calls: 1, errorCode: "http_error", retryable: true},
		{name: "redirects are not followed", status: 307, method: "models", calls: 1, errorCode: "http_error"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const key = "prompt-guard-probe-fixture"
			var calls atomic.Uint64
			node := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				assert.Equal(t, "Bearer "+key, request.Header.Get("Authorization"))
				switch request.URL.Path {
				case scenario.servedPrefix + "/v1/models":
					assert.Equal(t, http.MethodGet, request.Method)
					if scenario.status == 307 {
						writer.Header().Set("Location", "/unexpected")
					}
					writer.WriteHeader(scenario.status)
					_, _ = io.WriteString(writer, scenario.body)
				case scenario.servedPrefix + "/v1/chat/completions":
					assert.Equal(t, http.MethodPost, request.Method)
					var requestBody struct {
						Model string `json:"model"`
					}
					assert.NoError(t, common.DecodeJson(request.Body, &requestBody))
					assert.Equal(t, "draft-scanner", requestBody.Model)
					_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
				default:
					t.Error("unexpected probe destination")
				}
			}))
			defer node.Close()
			address := node.URL + scenario.address
			if scenario.address == "" {
				address += "/v1/chat/completions"
			}
			raw, err := common.Marshal(map[string]any{"promptGuardEndpoints": []promptGuardEndpoint{{Name: "scanner", URL: address, URLMode: scenario.urlMode, Model: "saved-scanner", Key: key}}})
			require.NoError(t, err)
			const instanceID = "prompt-guard-draft-fixture"
			stored, err := ProtectPromptGuardKeys(raw, nil, instanceID, true)
			require.NoError(t, err)
			instance := request_plugin_setting.Instance{ID: instanceID, Plugin: "content-moderation", Config: stored}
			draft := PromptGuardProbeDraft{Name: "scanner", URL: address, URLMode: scenario.urlMode, Model: "draft-scanner", Key: promptGuardStoredKey}
			result := ProbePromptGuardDraft(t.Context(), instance, draft)
			assert.Equal(t, scenario.errorCode == "", result.OK)
			assert.Equal(t, scenario.errorCode, result.ErrorCode)
			assert.Equal(t, scenario.retryable, result.Retryable)
			assert.Equal(t, scenario.method, result.ProbeMethod)
			assert.True(t, result.TokenApplied)
			assert.Equal(t, scenario.calls, calls.Load())
			assert.False(t, result.CheckedAt.IsZero())
			assert.Equal(t, "not_checked", PromptGuardEndpointHealth(instance)[0].Status, "a draft test cannot mark saved settings healthy")
			response, err := common.Marshal(result)
			require.NoError(t, err)
			assert.NotContains(t, string(response), key)
			assert.NotContains(t, string(response), node.URL)
			draft.URL = node.URL + "/changed/v1/chat/completions"
			denied := ProbePromptGuardDraft(t.Context(), instance, draft)
			assert.Equal(t, "stored_key_destination_changed", denied.ErrorCode)
			assert.False(t, denied.TokenApplied)
			draft.URL = address
			if draft.URLMode == "base" {
				draft.URLMode = "endpoint"
			} else {
				draft.URLMode = "base"
			}
			denied = ProbePromptGuardDraft(t.Context(), instance, draft)
			assert.Equal(t, "stored_key_destination_changed", denied.ErrorCode)
			assert.False(t, denied.TokenApplied)
			assert.Equal(t, scenario.calls, calls.Load())
		})
	}
}

func TestCyberSessionBlocksOnlyExactIdentityOrMatchingTranscript(t *testing.T) {
	server := miniredis.RunT(t)
	address := server.Addr()
	if real := os.Getenv("TEST_CYBER_REDIS_ADDR"); real != "" {
		host, _, err := net.SplitHostPort(real)
		require.NoError(t, err)
		require.True(t, net.ParseIP(host).IsLoopback(), "the Redis integration fixture must be local")
		address = real
	}
	client := useDedicatedModerationRedis(t, address)
	oldRedis, oldEnabled := common.RDB, common.RedisEnabled
	common.RDB, common.RedisEnabled = nil, false
	t.Cleanup(func() {
		common.RDB, common.RedisEnabled = oldRedis, oldEnabled
	})
	ctx := t.Context()
	prepare := func(body string) ModerationCyberInput {
		return PrepareModerationCyberInput(ctx, []byte(body))
	}
	const original = `{"input":[{"role":"user","content":"initial"},{"role":"assistant","content":"generated answer"},{"role":"user","content":"reviewed follow-up"}]}`
	const edited = `{"input":[{"content":"initial","role":"user"},{"content":"generated answer","role":"assistant"},{"role":"user","content":"changed follow-up"},{"role":"user","content":"extra"}]}`
	const unrelated = `{"input":[{"role":"user","content":"initial"},{"role":"assistant","content":"different answer"},{"role":"user","content":"changed follow-up"}]}`
	instance := &request_plugin_setting.Instance{ID: "scope-fixture", Plugin: "content-moderation", Config: []byte(`{"auditCyberSessionBlock":true,"auditCyberSessionTTL":40,"auditOnlyRecordUsers":[{"userId":2}]}`)}
	makePolicy := func(ctx context.Context, userID, keyID int, headers http.Header, ip, body string) ModerationCyberSession {
		return NewModerationCyberSession(ctx, instance, ModerationAuditRequest{UserID: userID, Token: &jsplugin.TransformToken{ID: keyID}}, types.RelayFormatOpenAIResponses, headers, ip, prepare(body))
	}
	clientHeaders := http.Header{"User-Agent": {"fixture/1.0"}, "X-Session-Id": {"stable-session"}}
	policy := makePolicy(WithCyberConnectionScope(ctx, "connection-1"), 1, 1, clientHeaders, "192.0.2.8", original)
	assert.False(t, policy.Blocked(ctx, prepare(original)))
	policy.Remember(ctx, prepare(original))
	assert.True(t, policy.Blocked(ctx, prepare(unrelated)), "explicit session identity takes precedence")
	assert.False(t, makePolicy(ctx, 1, 2, clientHeaders, "192.0.2.8", original).Blocked(ctx, prepare(original)), "another API token remains isolated")
	assert.False(t, makePolicy(ctx, 2, 1, clientHeaders, "192.0.2.8", original).Blocked(ctx, prepare(original)), "log-only users have no session blocking")
	transcript := http.Header{"User-Agent": {"fixture/2.0"}}
	assert.True(t, makePolicy(ctx, 1, 1, transcript, "192.0.2.8", edited).Blocked(ctx, prepare(edited)), "a continuation matches a verified history prefix even after a user-agent version change")
	assert.False(t, makePolicy(ctx, 1, 1, transcript, "192.0.2.8", unrelated).Blocked(ctx, prepare(unrelated)), "a matching length and first message alone are not a block")
	assert.False(t, makePolicy(ctx, 1, 1, transcript, "192.0.2.9", edited).Blocked(ctx, prepare(edited)), "the transcript gate stays within the source scope")
	assert.True(t, makePolicy(WithCyberConnectionScope(ctx, "connection-1"), 1, 1, transcript, "192.0.2.8", unrelated).Blocked(ctx, prepare(unrelated)), "the same WebSocket connection retains its block")

	t.Run("source scope follows the client across version and whitespace changes", func(t *testing.T) {
		headers := func(agent string) http.Header { return http.Header{"User-Agent": {agent}} }
		source := makePolicy(ctx, 1, 10, headers("Review CLI v1.2.3"), "192.0.2.10", original)
		source.Remember(ctx, prepare(original))
		upgraded := makePolicy(ctx, 1, 10, headers("REVIEW\tCLI v2.4"), "192.0.2.10", edited)
		assert.True(t, upgraded.Blocked(ctx, prepare(edited)))
		assert.False(t, upgraded.Blocked(ctx, prepare(unrelated)), "matching the source never replaces matching the transcript")
		other := makePolicy(ctx, 1, 10, headers("another CLI v2.4"), "192.0.2.10", edited)
		assert.False(t, other.Blocked(ctx, prepare(edited)))
	})
	t.Run("product identifiers retain their numeric prefix", func(t *testing.T) {
		source := makePolicy(ctx, 1, 11, http.Header{"User-Agent": {"7review/1.0"}}, "192.0.2.10", original)
		source.Remember(ctx, prepare(original))
		upgraded := makePolicy(ctx, 1, 11, http.Header{"User-Agent": {"7review/2.0"}}, "192.0.2.10", edited)
		assert.True(t, upgraded.Blocked(ctx, prepare(edited)))
		other := makePolicy(ctx, 1, 11, http.Header{"User-Agent": {"review/2.0"}}, "192.0.2.10", edited)
		assert.False(t, other.Blocked(ctx, prepare(edited)), "a different client product does not share the source scope")
	})

	t.Run("previously cached source scopes survive the normalization change", func(t *testing.T) {
		current := makePolicy(ctx, 1, 12, http.Header{"User-Agent": {"Review CLI v1.2.3"}}, "192.0.2.10", original)
		previous := current
		previous.scope = current.prefix + "scope:" + common.GenerateHMAC(common.GenerateHMAC("moderation/cyber-session/v1\x00scope-fixture\x0012")+"\x00192.0.2.10\x00review cli v1.2.3")
		previous.Remember(ctx, prepare(original))
		assert.True(t, current.Blocked(ctx, prepare(edited)))
		assert.False(t, current.Blocked(ctx, prepare(unrelated)))
	})

	t.Run("non user turns cannot widen the saved transcript prefix", func(t *testing.T) {
		const history = `{"input":[{"role":"user","content":"first turn"},{"type":"function_call","name":"lookup"},`
		for _, scenario := range []struct {
			tokenID    int
			tail       string
			canRewrite bool
		}{
			{17, `{"role":"user","content":[{"type":" TOOL_RESULT ","content":"old reply"}]}`, false},
			{18, `"old reply"`, false},
			{19, `{"type":" Input_Text ","text":"old reply"}`, true},
		} {
			body := history + scenario.tail + `]}`
			session := makePolicy(ctx, 1, scenario.tokenID, nil, "192.0.2.12", body)
			session.Remember(ctx, prepare(body))
			assert.True(t, session.Blocked(ctx, prepare(body)), "the exact refused transcript remains known")
			updated := strings.Replace(body, "old reply", "new reply", 1)
			assert.Equal(t, scenario.canRewrite, session.Blocked(ctx, prepare(updated)), scenario.tail)
		}
	})

	t.Run("oversized body lookup requires valid context but never seeds partial history", func(t *testing.T) {
		const first = `{"role":"user","content":"quoted bracket ] and escaped \"link\""}`
		const contextField = `"instructions":{"tone":"unchanged","controls":[-1.25e+2,0,true,null,false]}`
		seed := `{"input":[` + first + `],` + contextField + `}`
		largeValue := strings.Repeat("x", MaxCyberTranscriptBytes)
		long := `{"inpu\u0074":[` + first + `,{"role":"user","content":"` + largeValue + `\\\"tail"}],` + contextField + `}`
		known := makePolicy(ctx, 1, 13, nil, "192.0.2.12", seed)
		known.Remember(ctx, prepare(seed))
		assert.True(t, known.Blocked(ctx, prepare(long)), "only complete early items participate in the lookup")
		for _, candidate := range []string{
			strings.Replace(long, `"unchanged"`, `"changed"`, 1),
			strings.TrimSuffix(long, "}"),
			strings.TrimSuffix(long, "}") + `,"instr\u0075ctions":"another context"}`,
			`{"messages":[],` + strings.TrimPrefix(long, "{"),
			strings.Replace(long, `"unchanged"`, `"\u12X4"`, 1),
		} {
			assert.False(t, known.Blocked(ctx, prepare(candidate)), "invalid or different effective context cannot reuse history")
		}
		unknown := makePolicy(ctx, 1, 14, nil, "192.0.2.12", long)
		unknown.Remember(ctx, prepare(long))
		assert.False(t, unknown.Blocked(ctx, prepare(seed)), "the saved prefix cannot omit the unscanned item")

		complete := `{"irrelevant":"` + largeValue + `",` + strings.TrimPrefix(seed, "{")
		resolved := makePolicy(ctx, 1, 15, nil, "192.0.2.12", complete)
		resolved.Remember(ctx, prepare(complete))
		assert.True(t, resolved.Blocked(ctx, prepare(seed)), "an unrelated large field does not make the transcript incomplete")

		withKey := strings.TrimSuffix(long, "}") + `,"prompt_cache_key":"late-session-fixture"}`
		knownIdentity := makePolicy(ctx, 1, 16, nil, "192.0.2.12", withKey)
		knownIdentity.Remember(ctx, prepare(withKey))
		newTurn := `{"prompt_cache_key":"late-session-fixture","input":"another turn"}`
		assert.True(t, makePolicy(ctx, 1, 16, nil, "192.0.2.13", newTurn).Blocked(ctx, prepare(newTurn)), "an exact session identity survives an oversized input")
		assert.False(t, makePolicy(ctx, 1, 16, nil, "192.0.2.12", seed).Blocked(ctx, prepare(seed)), "remembering the explicit key does not seed the truncated transcript")
	})

	t.Run("a refused transcript with a large history item remains matchable", func(t *testing.T) {
		const ip = "192.0.2.12"
		const details = `"instructions":{"tone":"calm","format":"short"}`
		longText := strings.Repeat("树", 2*MaxCyberTranscriptBytes/3+1)
		seed := `{"input":[{"role":"user","content":"` + longText + `"},{"role":"assistant","content":"A garden plan"},{"role":"user","content":"First follow-up"}],` + details + `}`
		policy := makePolicy(ctx, 1, 20, nil, ip, seed)
		policy.Remember(ctx, prepare(seed))
		legacyLengths, err := client.ZRange(ctx, policy.scope, 0, -1).Result()
		require.NoError(t, err)
		assert.Empty(t, legacyLengths, "new histories leave the old receiver's length index untouched")
		assert.True(t, policy.Blocked(ctx, prepare(seed)), "the whole refused request, not just short histories, is indexed")
		continued := strings.Replace(seed, `"First follow-up"}]`, `"First follow-up"},{"role":"assistant","content":"A reply"}]`, 1)
		assert.True(t, policy.Blocked(ctx, prepare(continued)), "a complete long prefix remains matchable with new turns")
		reordered := strings.Replace(seed, `"tone":"calm","format":"short"`, `"format":"short","tone":"calm"`, 1)
		rewritten := strings.Replace(reordered, "First follow-up", "New follow-up", 1)
		assert.True(t, policy.Blocked(ctx, prepare(rewritten)), "the complete history before the latest user turn is also indexed")
		changedHistory := strings.Replace(seed, longText, "叶"+strings.TrimPrefix(longText, "树"), 1)
		assert.False(t, policy.Blocked(ctx, prepare(changedHistory)), "identical sizes and roles cannot substitute for identical content")
		assert.False(t, policy.Blocked(ctx, prepare(strings.Replace(seed, `"calm"`, `"brief"`, 1))), "effective instructions remain part of the identity")
	})

	t.Run("a large escaped string matches its equivalent short JSON encoding", func(t *testing.T) {
		const ip = "192.0.2.12"
		const repeated = MaxCyberTranscriptBytes/6 + 1
		longEncoding := `{"input":"` + strings.Repeat(`\u6811`, repeated) + `\ud83c\udf31!"}`
		shortEncoding := `{"input":"` + strings.Repeat("树", repeated) + `🌱!"}`
		policy := makePolicy(ctx, 1, 21, nil, ip, longEncoding)
		policy.Remember(ctx, prepare(longEncoding))
		assert.True(t, policy.Blocked(ctx, prepare(shortEncoding)))
		assert.False(t, policy.Blocked(ctx, prepare(strings.Replace(shortEncoding, "!", "?", 1))))
		require.NoError(t, client.Del(ctx, policy.wideHistoryIndex()).Err())
		assert.True(t, policy.Blocked(ctx, prepare(shortEncoding)), "a newly recorded complete compact history also remains readable through the old index")
		shortFirst := makePolicy(ctx, 1, 22, nil, ip, shortEncoding)
		shortFirst.Remember(ctx, prepare(shortEncoding))
		assert.True(t, shortFirst.Blocked(ctx, prepare(longEncoding)), "crossing the size boundary in either direction preserves identity")
		assert.False(t, shortFirst.Blocked(ctx, prepare(strings.Replace(longEncoding, "!", "?", 1))))
		require.NoError(t, client.Del(ctx, shortFirst.wideHistoryIndex()).Err())
		assert.True(t, shortFirst.Blocked(ctx, prepare(longEncoding)), "a pre-upgrade record can still match equivalent JSON")
	})

	t.Run("legacy transcript prefixes survive encoded context in replayable memory and disk bodies", func(t *testing.T) {
		const ip = "192.0.2.12"
		const count = MaxCyberTranscriptBytes/6 + 64
		const known = `{"role":"user","content":[{"type":"input_text","text":"a known turn"}]}`
		short := `{"instructions":{"note":"` + strings.Repeat("树", count) + `🌱\n\"\\/ok","number":-1.25e+2},"input":[` + known + `]}`
		long := `{"input":[` + known + `,{"role":"assistant","content":"` + strings.Repeat("x", MaxCyberTranscriptBytes) + `"}],"instructions":{"number":-1.25e+2,"note":"` + strings.Repeat(`\u6811`, count) + `\ud83c\udf31\u000a\u0022\u005c\/ok"}}`
		policy := makePolicy(ctx, 1, 23, nil, ip, short)
		policy.Remember(ctx, prepare(short))
		require.NoError(t, client.Del(ctx, policy.wideHistoryIndex()).Err())
		require.True(t, policy.Blocked(ctx, prepare(short)))
		config := common.GetDiskCacheConfig()
		t.Cleanup(func() { common.SetDiskCacheConfig(config) })
		for _, disk := range []bool{false, true} {
			t.Run(fmt.Sprintf("disk=%t", disk), func(test *testing.T) {
				common.SetDiskCacheConfig(common.DiskCacheConfig{Enabled: disk, ThresholdMB: 0, MaxSizeMB: 16, Path: test.TempDir()})
				storage, err := common.CreateBodyStorage([]byte(long))
				require.NoError(test, err)
				test.Cleanup(func() { require.NoError(test, storage.Close()) })
				require.Equal(test, disk, storage.IsDisk())
				_, err = storage.Seek(16, io.SeekStart)
				require.NoError(test, err)
				input := ReadModerationCyberInput(test.Context(), storage)
				assert.True(test, policy.Blocked(test.Context(), input))
				position, err := storage.Seek(0, io.SeekCurrent)
				require.NoError(test, err)
				assert.EqualValues(test, 16, position)
				body, err := storage.Bytes()
				require.NoError(test, err)
				assert.True(test, bytes.Equal(body, []byte(long)), "admission never rewrites the relayed body")
				require.NoError(test, storage.Close())
				assert.True(test, policy.Blocked(test.Context(), input), "replacing the request storage cannot change its original history")
			})
		}
		assert.False(t, policy.Blocked(ctx, prepare(strings.Replace(long, `\/ok`, `\/changed`, 1))), "different instructions are not equivalent")
		assert.False(t, policy.Blocked(ctx, prepare(strings.TrimSuffix(long, "}"))), "incomplete JSON must not reuse a recorded prefix")
		wide, err := client.Exists(ctx, policy.wideHistoryIndex()).Result()
		require.NoError(t, err)
		assert.Zero(t, wide, "admission does not create a new history record")
	})

	site := NewSiteModerationCyberSession(ModerationAuditRequest{UserID: 1, Token: &jsplugin.TransformToken{ID: 1}}, transcript, "192.0.2.8", ModerationCyberInput{})
	assert.False(t, site.Blocked(ctx, prepare(original)), "enabling a site policy does not promote old instance-scoped blocks")
	site.RememberSite(ctx, prepare(original), model.CyberSessionPolicy{Enabled: true, TTLSeconds: 120})
	site.RememberSite(ctx, prepare(unrelated), model.CyberSessionPolicy{Enabled: true, TTLSeconds: 20})
	assert.True(t, site.Blocked(ctx, prepare(original)))
	assert.True(t, site.Blocked(ctx, prepare(unrelated)))
	if address != server.Addr() {
		ttl, err := client.PTTL(ctx, site.scope).Result()
		require.NoError(t, err)
		assert.Greater(t, ttl, 20*time.Second, "the shared Redis index keeps older unexpired prefixes")
		assert.LessOrEqual(t, ttl, 120*time.Second)
		return
	}
	server.FastForward(41 * time.Second)
	assert.False(t, policy.Blocked(ctx, prepare(original)), "expired entries do not block")
	assert.False(t, site.Blocked(ctx, prepare(unrelated)), "new hits use the newly saved TTL")
	assert.True(t, site.Blocked(ctx, prepare(original)), "a shorter TTL for another hit does not expire existing history prefixes")
	server.FastForward(80 * time.Second)
	assert.False(t, site.Blocked(ctx, prepare(original)))
	assert.NotContains(t, strings.Join(server.Keys(), " "), "stable-session")
	server.Close()
	assert.False(t, policy.Blocked(ctx, prepare(original)), "cache unavailability does not create a local rejection")
}

func TestUpstreamCyberPolicyOnlyTrustsStructuredRefusalsAndValidUsage(t *testing.T) {
	for _, fixture := range []struct {
		name, body string
		hit        bool
		tokens     int
	}{
		{"Responses terminal usage", `{"type":"response.failed","response":{"error":{"code":" Cyber_Policy "},"usage":{"input_tokens":7,"output_tokens":2}}}`, true, 9},
		{"empty outer code uses the nested refusal", `{"type":"response.failed","error":{"code":""},"response":{"error":{"code":"cyber_policy"},"usage":{"input_tokens":7,"output_tokens":2}}}`, true, 9},
		{"nonempty outer code takes precedence", `{"type":"response.failed","error":{"code":"invalid_request"},"response":{"error":{"code":"cyber_policy"}}}`, false, 0},
		{"Chat token aliases", `{"error":{"code":"cyber_policy"},"usage":{"prompt_tokens":4,"completion_tokens":3}}`, true, 7},
		{"bare Responses error", `{"type":"error","code":"cyber_policy"}`, true, 0},
		{"explicit zero does not read an alias", `{"error":{"code":"cyber_policy"},"usage":{"input_tokens":0,"prompt_tokens":9}}`, true, 0},
		{"out of range reported use", `{"error":{"code":"cyber_policy"},"usage":{"input_tokens":1073741824,"output_tokens":2}}`, true, 0},
		{"invalid negative use", `{"error":{"code":"cyber_policy"},"usage":{"input_tokens":-7,"output_tokens":2}}`, true, 0},
		{"error text is not a policy code", `{"error":{"code":"invalid_request","message":"cyber_policy"}}`, false, 0},
		{"generated text is not a refusal", `{"choices":[{"message":{"content":"cyber_policy"}}]}`, false, 0},
		{"malformed payload", `{"error":{"code":"cyber_policy"}`, false, 0},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			result := ParseUpstreamCyberPolicy([]byte(fixture.body), 200)
			if !fixture.hit {
				require.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.True(t, IsUpstreamCyberPolicy(result))
			assert.Equal(t, 400, result.StatusCode)
			assert.Equal(t, fixture.tokens, UpstreamCyberPolicyUsage(result).TotalTokens)
			ResetStatusCode(result, `{"400":500}`)
			assert.Equal(t, 400, result.StatusCode)
		})
	}
	t.Run("refusal message can use a different error envelope from the code", func(t *testing.T) {
		for _, fixture := range []struct{ body, message string }{
			{`{"error":{"code":"cyber_policy"},"response":{"error":{"message":"Nested refusal reason"}}}`, "Nested refusal reason"},
			{`{"error":{"message":"Outer refusal reason"},"response":{"error":{"code":"cyber_policy","message":"Nested fallback"}}}`, "Outer refusal reason"},
			{`{"type":"error","code":"cyber_policy","message":"Bare refusal reason"}`, "Bare refusal reason"},
		} {
			failure := ParseUpstreamCyberPolicy([]byte(fixture.body), http.StatusForbidden)
			require.NotNil(t, failure)
			assert.Equal(t, fixture.message, failure.ToOpenAIError().Message)
		}
	})
}

func TestUpstreamCyberPolicyAuditDoesNotRequireActiveModeration(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.Option{}, &model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{},
		&model.ContentModerationIncident{}, &model.ContentModerationSuspension{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk := model.ActiveModerationRiskControl().Err() == nil
	previousOptions := common.OptionMap
	common.OptionMap = make(map[string]string)
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.Background()
		version, err := model.SaveModerationLogOnlyUsers(ctx, version, []int{})
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousInstances)}))
		common.OptionMap = previousOptions
	})
	user := model.User{Username: "upstream-cyber-fixture", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AffCode: "cybfixture"}
	require.NoError(t, database.Create(&user).Error)
	const requestModel = "gpt-fixture"
	profile := request_plugin_setting.Instance{ID: "disabled-moderation", Plugin: "content-moderation", Name: "Disabled policy", Groups: []string{"default"},
		Config: []byte(`{"auditMode":"off","auditSampleRate":0,"auditStoreExcerpt":true,"auditCyberPolicyEmail":false,"auditAutoBanEnabled":false,"auditBanThreshold":1,"auditBanHits":1,"auditModelFilter":"include","auditModelNames":"GPT-FIXTURE"}`)}
	excluded := profile
	excluded.Config = []byte(`{"auditMode":"off","auditStoreExcerpt":true,"auditCyberPolicyEmail":true,"auditAutoBanEnabled":false,"auditCyberPolicyExcludeFromBanCount":true}`)
	private := profile
	private.Config = []byte(`{"auditMode":"off","auditStoreExcerpt":false,"auditCyberPolicyEmail":false,"auditAutoBanEnabled":false}`)
	strictModel := profile
	strictModel.Config = []byte(`{"auditMode":"off","auditModelFilter":"include","auditModelNames":" gpt-ſ \n GPT-ſ ","auditCyberPolicyEmail":false,"auditAutoBanEnabled":false}`)
	t.Run("the canonical Unicode model list persists in the settings snapshot", func(t *testing.T) {
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		validated, err := plugin.ValidateConfig(strictModel.Config)
		require.NoError(t, err)
		strictModel.Config = validated
		encoded, err := common.Marshal([]request_plugin_setting.Instance{strictModel})
		require.NoError(t, err)
		version, err = model.SaveRequestPluginConfig(t.Context(), version, string(encoded))
		require.NoError(t, err)
		stored, storedVersion, err := model.ReadRequestPluginConfig(t.Context())
		require.NoError(t, err)
		require.Len(t, stored, 1)
		assert.Equal(t, version, storedVersion)
		assert.Equal(t, "gpt-ſ", gjson.GetBytes(stored[0].Config, "auditModelNames").Str)
	})
	const payload = `{"type":"response.failed","error":{"code":"cyber_policy","type":"invalid_request_error"},"response":{"status":"failed","error":{"message":"Denied by provider, token=fixture-sensitive-value; context https://audit.example.invalid/fixture-private-path#fixture-private-fragment"},"usage":{"input_tokens":7,"output_tokens":0},"input":"private echoed fixture","headers":{"Authorization":"private fixture header"}}}`
	failure := ParseUpstreamCyberPolicy([]byte(payload), http.StatusForbidden)
	require.NotNil(t, failure)
	for _, fixture := range []struct {
		name, group, modelName string
		profiles               []request_plugin_setting.Instance
		bound                  []string
		listUser, pause        bool
		mode, mail             string
		count                  *int64
		retainEvidence         bool
	}{
		{"disabled-profile", "default", requestModel, []request_plugin_setting.Instance{profile}, nil, false, false, "post_upstream", "", new(int64(1)), true},
		{"other-group", "other", requestModel, []request_plugin_setting.Instance{profile}, nil, false, false, "", "", nil, false},
		{"other-model", "default", "another-model", []request_plugin_setting.Instance{profile}, nil, false, false, "", "", nil, false},
		{"bound-disabled-profile", "other", requestModel, []request_plugin_setting.Instance{profile}, []string{profile.ID}, false, false, "post_upstream", "", new(int64(2)), true},
		{"explicit-off", "default", requestModel, []request_plugin_setting.Instance{{ID: "opted-out", Plugin: profile.Plugin, Name: "Opted out", Global: true, Config: []byte(`{"auditCyberPolicy":false}`)}}, nil, false, false, "", "", nil, false},
		{"host-default", "default", requestModel, []request_plugin_setting.Instance{}, nil, false, false, "post_upstream", "not_sent", new(int64(3)), true},
		{"excerpt-opt-out", "default", requestModel, []request_plugin_setting.Instance{private}, nil, false, false, "post_upstream", "", new(int64(4)), false},
		{"count-exclusion-still-queues-mail", "default", requestModel, []request_plugin_setting.Instance{excluded}, nil, false, false, "post_upstream", "not_sent", new(int64(0)), true},
		{"log-only", "default", requestModel, []request_plugin_setting.Instance{profile}, nil, true, false, "only_record", "", nil, true},
		{"unicode-simple-fold-does-not-match-the-lowercase-model", "default", "gpt-s", []request_plugin_setting.Instance{strictModel}, nil, false, false, "", "", nil, false},
		{"master-off", "default", requestModel, []request_plugin_setting.Instance{}, nil, false, true, "", "", nil, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			encoded, err := common.Marshal(fixture.profiles)
			require.NoError(t, err)
			version, err = model.SaveRequestPluginConfig(t.Context(), version, string(encoded))
			require.NoError(t, err)
			if fixture.listUser {
				version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{user.Id})
				require.NoError(t, err)
			}
			if fixture.pause {
				version, err = model.SaveModerationRiskControl(t.Context(), version, false)
				require.NoError(t, err)
			}
			ctx := context.WithValue(t.Context(), common.RequestIdKey, fixture.name)
			request := ModerationAuditRequest{Model: fixture.modelName, UserID: user.Id, Group: fixture.group, Endpoint: "/v1/responses", Token: &jsplugin.TransformToken{ID: 99, Name: "Fixture API key"}}
			RecordUpstreamCyberPolicyAudits(ctx, request, fixture.bound, http.StatusForbidden, failure)
			require.Eventually(t, func() bool {
				queues := ModerationQueueStatuses()
				return queues["records"].Active+queues["records"].Pending+queues["notifications"].Active+queues["notifications"].Pending == 0
			}, 5*time.Second, 10*time.Millisecond)
			rows, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: fixture.name, Limit: 2})
			require.NoError(t, err)
			if fixture.mode == "" {
				assert.Empty(t, rows)
				return
			}
			require.Len(t, rows, 1)
			event := rows[0]
			assert.Equal(t, model.ModerationAuditCyberPolicy, event.Decision)
			assert.Equal(t, fixture.mode, event.Mode)
			assert.Equal(t, fixture.count, event.ViolationCount)
			assert.Equal(t, fixture.mail, event.HitEmail)
			assert.Empty(t, event.RiskHash)
			assert.False(t, event.AutoDisabled)
			assert.Equal(t, fixture.group, event.GroupName)
			assert.Equal(t, requestModel, event.Model)
			assert.Equal(t, http.StatusForbidden, event.UpstreamStatus)
			encoded, err = common.Marshal(event)
			require.NoError(t, err)
			evidence := gjson.GetBytes(encoded, "upstream_evidence")
			if len(fixture.profiles) > 0 {
				assert.Equal(t, profile.ID, event.InstanceID)
			} else {
				assert.Equal(t, "CyberPolicy", event.InstanceName)
				assert.Empty(t, event.InstanceID)
			}
			if fixture.retainEvidence {
				assert.Contains(t, event.InputExcerpt, "Denied by provider")
				assert.NotContains(t, event.InputExcerpt, "fixture-sensitive-value")
				assert.NotContains(t, event.InputExcerpt, "fixture-private-path")
				assert.NotContains(t, event.InputExcerpt, "fixture-private-fragment")
				assert.JSONEq(t, `{"code":"cyber_policy","event":"response.failed","response_status":"failed","error_type":"invalid_request_error","input_tokens":7,"output_tokens":0}`, evidence.Str)
			} else {
				assert.Empty(t, event.InputExcerpt)
				assert.False(t, evidence.Exists())
			}
			assert.NotContains(t, string(encoded), "private echoed fixture")
			assert.NotContains(t, string(encoded), "private fixture header")
		})
	}
	var stored model.User
	require.NoError(t, database.First(&stored, user.Id).Error)
	assert.Equal(t, common.UserStatusEnabled, stored.Status)
}

func TestModerationExcerptRemovesRecognizableSecretsBeforeTruncating(t *testing.T) {
	text := redactAuditExcerpt("Authorization: Bearer demo-sample-secret\n" + strings.Repeat("样", 300))
	assert.Equal(t, 240, utf8.RuneCountInString(text))
	assert.Contains(t, text, "[redacted]")
	assert.NotContains(t, text, "demo-sample-secret")
	assert.NotContains(t, text, "\n")
	const identifier = "100a200b-300c-400d-800e-f00000000001"
	const jwtFixture = "eyJmaXh0dXJlIjoxfQ.Zml4dHVyZS1wYXlsb2Fk.Zml4dHVyZS1zaWduYXR1cmU"
	prefix := strings.Repeat("样", 229) + " "
	assert.Equal(t, prefix+"[redacted]", redactAuditExcerpt(prefix+jwtFixture), "a token crossing the excerpt boundary is not partially displayed")
	for _, fixture := range []struct {
		name, body string
		removed    []string
	}{
		{"signed URL path and fragment", `reference https://audit.example.invalid/fixture-private-path#fixture-private-fragment outcome`, []string{"fixture-private-path", "fixture-private-fragment"}},
		{"unlabeled JWT", "reference " + jwtFixture + " outcome", []string{jwtFixture}},
		{"quoted basic authorization", `"Proxy-Authorization": "Basic Zml4dHVyZTpzYW1wbGU=" outcome`, []string{"Zml4dHVyZTpzYW1wbGU="}},
		{"cookie with multiple values", "Cookie: fixture=a-cookie-value; session=another-cookie-value\n outcome", []string{"a-cookie-value", "another-cookie-value"}},
		{"quoted refresh token", `"refresh_token": "synthetic token with spaces" outcome`, []string{"synthetic", "with spaces"}},
		{"opaque identifier in user text", "reference " + identifier + " outcome", []string{identifier}},
		{"opaque encoded value", "reference " + strings.Repeat("ABCxyz+/", 7) + "= outcome", []string{strings.Repeat("ABCxyz+/", 7)}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			excerpt := redactAuditExcerpt(fixture.body)
			assert.Contains(t, excerpt, "[redacted]")
			assert.Contains(t, excerpt, "outcome")
			for _, secret := range fixture.removed {
				assert.NotContains(t, excerpt, secret)
			}
		})
	}
	t.Run("structured request identifiers remain available to correlate logs", func(t *testing.T) {
		trace := (promptGuardTrace{RequestID: identifier, Model: strings.Repeat("1a", 16)}).sanitized()
		assert.Equal(t, identifier, trace.RequestID)
		assert.Equal(t, strings.Repeat("1a", 16), trace.Model)
	})
	t.Run("prompt guard preview hides sensitive input before keeping its head", func(t *testing.T) {
		for _, fixture := range []struct {
			name, input, hidden string
		}{
			{"opaque canary", "AUDIT_CANARY_fixture-id", "fixture-"},
			{"space separated password", "password fixture-password", "fixture-"},
			{"short prefixed key", "rk-fixture99", "fixture99"},
			{"compound space separated key", "token xy-ghp_fixturesuffix", "xy-"},
			{"dotted phone number", "202.555.0147", "202.555"},
			{"punctuated assigned secret", "password=fixture-head!hidden-tail", "hidden-tail"},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				full := fixture.input + " " + strings.Repeat("unrelated context for the audit preview ", 5) + "example"
				audit := ModerationAudit{options: moderationAuditOptions{KeepExcerpt: true}}
				assert.Equal(t, full, audit.capturePromptGuardInput(promptGuardTextFromStrings(full)))
				assert.NotContains(t, audit.event.InputExcerpt, fixture.hidden)
				assert.Contains(t, audit.event.InputExcerpt, "[redacted]")
			})
		}
		assert.Empty(t, redactedPromptGuardPreview(" \t\n"))
	})
}

func TestModerationSuspensionKeepsItsThresholdWithoutEnablingOnSaveOrRollback(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	for _, fixture := range []struct {
		name, config string
		enabled      bool
		threshold    int
		legacyHits   int
	}{
		{"new instance is off", `{}`, false, 10, 0},
		{"legacy zero stays off", `{"auditBanHits":0}`, false, 10, 0},
		{"legacy nonzero stays enabled", `{"auditBanHits":23}`, true, 23, 23},
		{"retained threshold alone does not enable", `{"auditBanThreshold":31}`, false, 31, 0},
		{"explicit off wins over stale legacy value", `{"auditAutoBanEnabled":false,"auditBanThreshold":17,"auditBanHits":99}`, false, 17, 0},
		{"explicit off keeps a legacy threshold", `{"auditAutoBanEnabled":false,"auditBanHits":23}`, false, 23, 0},
		{"explicit on uses retained threshold", `{"auditAutoBanEnabled":true,"auditBanThreshold":17}`, true, 17, 17},
		{"explicit on can use the default threshold", `{"auditAutoBanEnabled":true}`, true, 10, 10},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			validated, err := plugin.ValidateConfig([]byte(fixture.config))
			require.NoError(t, err)
			expected := ModerationSuspensionSettings{Enabled: fixture.enabled, Threshold: fixture.threshold, WindowHours: 720}
			assert.Equal(t, expected, ReadModerationSuspensionSettings(validated))
			var options moderationAuditOptions
			require.NoError(t, common.Unmarshal(validated, &options))
			assert.Equal(t, expected, options.moderationSuspensionConfig.resolved())
			saved, err := NormalizeModerationSuspensionConfig(validated)
			require.NoError(t, err)
			assert.Equal(t, expected, ReadModerationSuspensionSettings(saved))
			var oldReceiver struct {
				BanHits int `json:"auditBanHits"`
			}
			require.NoError(t, common.Unmarshal(saved, &oldReceiver))
			assert.Equal(t, fixture.legacyHits, oldReceiver.BanHits, "an older receiver must keep the same effective behavior")
			resaved, err := NormalizeModerationSuspensionConfig(saved)
			require.NoError(t, err)
			assert.JSONEq(t, string(saved), string(resaved))
		})
	}
	t.Run("one_year_window_is_saved_without_enabling_suspension", func(t *testing.T) {
		validated, err := plugin.ValidateConfig([]byte(`{"auditAutoBanEnabled":false,"auditBanThreshold":17,"auditBanHits":99,"auditBanWindowHours":8760}`))
		require.NoError(t, err)
		saved, err := NormalizeModerationSuspensionConfig(validated)
		require.NoError(t, err)
		assert.Equal(t, ModerationSuspensionSettings{Enabled: false, Threshold: 17, WindowHours: 8760}, ReadModerationSuspensionSettings(saved))
		assert.Zero(t, gjson.GetBytes(saved, "auditBanHits").Int())
		_, err = plugin.ValidateConfig([]byte(`{"auditBanWindowHours":8761}`))
		assert.Error(t, err)
	})
}

func TestModerationMailTemplateExpandsMetadataAndEscapesText(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	validated, err := plugin.ValidateConfig([]byte(`{"auditEmailOnHit":false,"auditEmailOnBan":false,"auditHitEmailTemplate":{"subject":"Review {{request_id}}\nFor {{group_name}}","body":"<b>{{model}}</b>\n{{moderation_category}}: {{moderation_score}}\nMatches {{matched_categories}}\nViolations {{violation_count}}\nThreshold {{ban_threshold}}"}}`))
	require.NoError(t, err)
	var options moderationAuditOptions
	require.NoError(t, common.Unmarshal(validated, &options))
	assert.False(t, options.NotifyHit)
	assert.False(t, options.NotifyBan)
	assert.Zero(t, options.BanHits)
	event := &model.ContentModerationAudit{RequestID: "req-fixture", Model: "<test-model>", Engine: "openai", Decision: model.ModerationAuditBlock,
		Category: "violence", MatchedCategories: []string{"violence", "violence/graphic"}, Scores: `{"harassment":0.97,"violence":0.95,"violence/graphic":0.96}`,
		InputExcerpt: "private fixture", ViolationCount: new(int64(2)), ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{GroupName: "Pro review"}}
	recipient := model.ModerationActionResult{Language: "en"}
	notice := moderationNoticeForDelivery(options.HitEmail, event, 10, recipient, false)
	assert.Equal(t, "Review req-fixture For Pro review", notice.subject)
	assert.Equal(t, "<p>&lt;b&gt;&lt;test-model&gt;&lt;/b&gt;<br>harassment: 0.970<br>Matches violence, violence/graphic<br>Violations 2<br>Threshold 10</p>", notice.body)
	assert.NotContains(t, notice.body, event.InputExcerpt)

	fallback := moderationNoticeForDelivery(options.BanEmail, event, 10, recipient, true)
	assert.NotEmpty(t, fallback.subject)
	assert.Contains(t, fallback.body, event.RequestID)
	defaultHit := moderationNoticeForDelivery(moderationMailTemplate{}, event, 0, recipient, false)
	assert.Contains(t, defaultHit.body, "Matched categories: violence, violence/graphic.")
	assert.Contains(t, defaultHit.body, "Highest score: harassment (0.970).")
	assert.Contains(t, defaultHit.body, "Violations in the current window: 2.")

	t.Run("default notices identify the site and describe the event", func(t *testing.T) {
		common.OptionMapRWMutex.Lock()
		previous := common.SystemName
		common.SystemName = "Audit Fixture\r\nGateway"
		common.OptionMapRWMutex.Unlock()
		t.Cleanup(func() {
			common.OptionMapRWMutex.Lock()
			common.SystemName = previous
			common.OptionMapRWMutex.Unlock()
		})
		fixture := *event
		fixture.CreatedAt = 1767225600
		for _, locale := range []string{"en", "zh-CN", "zh-TW"} {
			for _, scenario := range []struct {
				kind       string
				suspension bool
			}{
				{model.ModerationMailHit, false},
				{model.ModerationMailSuspension, true},
			} {
				t.Run(locale+"/"+scenario.kind, func(t *testing.T) {
					recipient := model.ModerationActionResult{Language: locale, Recipient: "<Reviewer>", Email: "reviewer@example.test"}
					actual := moderationNoticeForDelivery(moderationMailTemplate{}, &fixture, 10, recipient, scenario.suspension)
					assert.True(t, strings.HasPrefix(actual.subject, "[Audit Fixture Gateway] "))
					assert.NotContains(t, actual.subject, "\r")
					assert.NotContains(t, actual.subject, "\n")
					for _, field := range []string{"&lt;Reviewer&gt;", "Pro review", "2026-01-01T00:00:00Z", "req-fixture", "0.970", "2 / 10"} {
						assert.Contains(t, actual.body, field)
					}
					assert.NotContains(t, actual.body, fixture.InputExcerpt)
					preview, err := PreviewModerationMailTemplate(scenario.kind, DefaultModerationMailTemplate(scenario.kind, locale), nil)
					require.NoError(t, err)
					assert.Equal(t, actual.subject, preview.Subject)
					for _, field := range []string{"Reviewer", "Demo group", "2026-01-01T00:00:00Z", "preview-20260101", "0.950", "2 / 10"} {
						assert.Contains(t, preview.HTML, field)
					}
					assert.NotContains(t, preview.HTML, "{{")
				})
			}
		}
	})
}

func TestModerationQueueBoundsPendingWorkWithoutWaiting(t *testing.T) {
	queue := newModerationQueue(1, 3)
	proceed := make(chan struct{})
	t.Cleanup(func() { close(proceed) })
	job := moderationJob{instance: "audit-fixture", workers: 1, bytes: 64, run: func(ctx context.Context) {
		select {
		case <-proceed:
		case <-ctx.Done():
		}
	}}
	require.True(t, queue.enqueue(job, 1))
	require.True(t, queue.enqueue(job, 1))
	assert.False(t, queue.enqueue(job, 1))
	assert.Equal(t, ModerationQueueStatus{Active: 1, Pending: 1, Dropped: 1, Enqueued: 2}, queue.status())

	other := moderationJob{instance: "other", workers: 1, bytes: 16<<20 - 65, run: job.run}
	require.True(t, queue.enqueue(other, 3))
	other.bytes = 2
	assert.False(t, queue.enqueue(other, 3))
	other.bytes = 1
	require.True(t, queue.enqueue(other, 3))
	assert.False(t, queue.enqueue(moderationJob{instance: "third", workers: 1, run: job.run}, 3))
	assert.Equal(t, ModerationQueueStatus{Active: 1, Pending: 3, Dropped: 3, Enqueued: 4}, queue.status())
	statuses := map[string]ModerationObservationStatus{
		"audit-fixture": {Accepting: true, WorkerLimit: 1, QueueCapacity: 1},
		"other":         {Accepting: true, WorkerLimit: 1, QueueCapacity: 3},
	}
	queue.fillObservationStatuses(statuses)
	assert.Equal(t, ModerationObservationStatus{Accepting: true, WorkerLimit: 1, ActiveWorkers: 1, Pending: 1, QueueCapacity: 1}, statuses["audit-fixture"])
	assert.Equal(t, ModerationObservationStatus{Accepting: true, WorkerLimit: 1, Pending: 2, QueueCapacity: 3}, statuses["other"], "node saturation leaves no idle worker slot")
}

func TestModerationQueueDispatchesOldestRunnableWork(t *testing.T) {
	queue := newModerationQueue(2, 3)
	busy, releaseBusy := context.WithCancel(t.Context())
	t.Cleanup(releaseBusy)
	other, releaseOther := context.WithCancel(t.Context())
	t.Cleanup(releaseOther)
	started := make(chan string, 3)

	for _, test := range []struct {
		instance string
		release  context.Context
	}{{"busy", busy}, {"other", other}} {
		require.True(t, queue.enqueue(moderationJob{instance: test.instance, workers: 1, run: func(ctx context.Context) {
			select {
			case <-test.release.Done():
			case <-ctx.Done():
			}
		}}, 3))
	}
	for _, test := range []struct{ instance, label string }{
		{"busy", "ahead but busy"},
		{"new", "first eligible"},
		{"later", "second eligible"},
	} {
		require.True(t, queue.enqueue(moderationJob{instance: test.instance, workers: 1, run: func(context.Context) {
			started <- test.label
		}}, 3))
	}
	releaseOther()
	for _, expected := range []string{"first eligible", "second eligible", "ahead but busy"} {
		if expected == "ahead but busy" {
			releaseBusy()
		}
		select {
		case actual := <-started:
			assert.Equal(t, expected, actual)
		case <-time.After(5 * time.Second):
			t.Fatalf("queued job did not start: %s", expected)
		}
	}
}

func TestModerationObservationCapacityConfig(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	for _, test := range []struct {
		name, config    string
		workers, queued int
	}{
		{"default", `{}`, 4, 32768},
		{"existing settings", `{"auditWorkers":2,"auditQueueLimit":512}`, 2, 512},
		{"maximum", `{"auditWorkers":32,"auditQueueLimit":100000}`, 32, 100000},
	} {
		t.Run(test.name, func(t *testing.T) {
			validated, err := plugin.ValidateConfig([]byte(test.config))
			require.NoError(t, err)
			var options moderationAuditOptions
			require.NoError(t, common.Unmarshal(validated, &options))
			assert.Equal(t, test.workers, options.Workers)
			assert.Equal(t, test.queued, options.QueueLimit)
		})
	}
	for _, config := range []string{`{"auditWorkers":33}`, `{"auditQueueLimit":100001}`} {
		_, err := plugin.ValidateConfig([]byte(config))
		assert.Error(t, err)
	}
}

func TestModerationQueueSharesCapacityWithSynchronousRecords(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.Option{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	instance := request_plugin_setting.Instance{ID: "shared-queue-fixture", Name: "Fixture", Plugin: "content-moderation", Enabled: true, Global: true}
	configure := func(workers int) {
		raw, err := common.Marshal(map[string]any{"auditWorkers": workers, "auditQueueLimit": 1, "auditRecordNonHits": true, "apiKey": "observation-test-key",
			"auditOnlyRecordUsers": []map[string]int{{"userId": 72}}})
		require.NoError(t, err)
		instance.Config, err = plugin.ValidateConfig(raw)
		require.NoError(t, err)
		encoded, err := common.Marshal([]request_plugin_setting.Instance{instance})
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(encoded)}))
	}
	configure(1)
	newAudit := func(ctx context.Context, id string, userID int) *ModerationAudit {
		audit := NewModerationAudit(context.WithValue(ctx, common.RequestIdKey, id), plugin, &instance, ModerationAuditRequest{Stage: "ingress", UserID: userID})
		require.NotNil(t, audit)
		return audit
	}
	gate, release := context.WithCancel(t.Context())
	t.Cleanup(func() {
		release()
		require.Eventually(t, func() bool {
			shared, auxiliary := moderationObservations.status(), moderationRecords.status()
			return shared.Active == 0 && shared.Pending == 0 && auxiliary.Active == 0 && auxiliary.Pending == 0
		}, 3*time.Second, 10*time.Millisecond)
	})
	started := make(chan struct{})
	before := moderationObservations.status()
	observed := newAudit(t.Context(), "shared-observation", 72)
	require.True(t, observed.Enqueue(64, func(ctx context.Context, _ *request_plugin_setting.Instance) {
		close(started)
		select {
		case <-gate.Done():
		case <-ctx.Done():
			return
		}
		observed.fetchCount++
		observed.Record(ctx, "continue", "", "", false, nil, nil)
	}))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the observation worker did not start")
	}
	const recorded, discarded = "shared-recorded-block", "shared-discarded-block"
	riskControl, pause := context.WithCancel(t.Context())
	t.Cleanup(pause)
	auditContext, cancelAudit := WithModerationRiskControl(t.Context(), riskControl)
	t.Cleanup(cancelAudit)
	newAudit(auditContext, recorded, 71).Record(auditContext, "reject", "moderation.keyword", "keyword", false, nil, nil)
	status := ModerationObservationStatuses([]request_plugin_setting.Instance{instance}, true)[instance.ID]
	require.Equal(t, ModerationObservationStatus{Accepting: true, ActiveWorkers: 1, WorkerLimit: 1, Pending: 1, QueueCapacity: 1}, status)
	newAudit(t.Context(), discarded, 71).Record(t.Context(), "reject", "moderation.keyword", "keyword", false, nil, nil)
	assert.False(t, newAudit(t.Context(), "shared-discarded-observation", 72).Enqueue(64, func(context.Context, *request_plugin_setting.Instance) {
		t.Error("a dropped observation must not run")
	}))
	rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: recorded, Limit: 1})
	require.NoError(t, err)
	assert.Empty(t, rows, "the blocked worker must hold the synchronous record in the shared queue")

	pause()
	configure(2)
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: recorded, Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, model.ModerationAuditBlock, rows[0].Decision)
			assert.NotNil(probe, rows[0].QueueDelayMS)
		}
	}, 3*time.Second, 10*time.Millisecond, "increasing the limit processes the admitted record without waiting for the first worker")
	release()
	require.Eventually(t, func() bool { return moderationObservations.status().Processed == before.Processed+2 }, 3*time.Second, 10*time.Millisecond)
	rows, _, err = model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "shared-observation", Limit: 1})
	require.NoError(t, err)
	require.Len(t, rows, 1, "the observation persists its result before giving up the shared worker slot")
	assert.Equal(t, model.ModerationAuditPass, rows[0].Decision)
	assert.NotNil(t, rows[0].QueueDelayMS)
	rows, _, err = model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: discarded, Limit: 1})
	require.NoError(t, err)
	assert.Empty(t, rows)
	after := moderationObservations.status()
	assert.EqualValues(t, 2, after.Enqueued-before.Enqueued)
	assert.EqualValues(t, 2, after.Dropped-before.Dropped)
}

func TestModerationAuditRecordsTruncatedHitsAsBlocks(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.Option{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	for _, fixture := range []struct {
		name, stage, code, category string
		notice                      jsplugin.LocalizedText
		findings                    []jsplugin.TransformFinding
		response                    string
		config                      string
		highest                     string
		matches                     []string
	}{
		{name: "truncated", stage: "ingress", code: "moderation.flagged", category: "violence", notice: jsplugin.LocalizedText{"en": "Only the prefix was audited"},
			findings: []jsplugin.TransformFinding{{Rule: "moderation.input_truncated", Category: "input_truncated", Count: 1}, {Rule: "violence", Category: "violence", Count: 1},
				{Rule: "violence/graphic", Category: "violence/graphic", Count: 1}},
			response: `{"results":[{"category_scores":{"harassment":0.97,"violence":0.95,"violence/graphic":0.96}}]}`, highest: "harassment", matches: []string{"violence", "violence/graphic"}},
		{name: "keyword", stage: "ingress", code: "moderation.keyword", category: "keyword", highest: "keyword", matches: []string{"keyword"}},
		{name: "reply scores reflect the first verdict that stopped the reply", stage: "reply", code: "moderation.flagged", category: "violence",
			findings: []jsplugin.TransformFinding{{Rule: "violence", Category: "violence", Count: 1}},
			response: `{"results":[{"category_scores":{"violence":0.95}},{"category_scores":{"harassment":1}}]}`, highest: "violence", matches: []string{"violence"}},
		{name: "provider flags retain the additional verdicts they inspect", stage: "reply", code: "moderation.flagged", category: "violence",
			findings: []jsplugin.TransformFinding{{Rule: "violence", Category: "violence", Count: 1}}, config: `{"openAIScorePolicy":"provider_flags"}`,
			response: `{"results":[{"category_scores":{"violence":0.95}},{"category_scores":{"harassment":1}}]}`, highest: "harassment", matches: []string{"violence"}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			requestID := "parity-audit-" + fixture.name
			audit := &ModerationAudit{event: model.ContentModerationAudit{RequestID: requestID, UserID: 71, InstanceID: "parity-fixture", InstanceName: "Fixture",
				Engine: "openai", Stage: fixture.stage, Mode: "enforce", CreatedAt: time.Now().Unix()}, stage: fixture.stage}
			audit.ConfigureCapture(plugin, &request_plugin_setting.Instance{Config: []byte(fixture.config)})
			if fixture.response != "" {
				audit.captureScores([]byte(fixture.response))
			}
			audit.Record(t.Context(), "reject", fixture.code, fixture.category, false, fixture.notice, fixture.findings)
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
				if !assert.NoError(probe, err) || !assert.Len(probe, rows, 1) {
					return
				}
				saved := rows[0]
				assert.Equal(probe, model.ModerationAuditBlock, saved.Decision)
				assert.Equal(probe, fixture.category, saved.Category)
				assert.Empty(probe, saved.FailureClass)
				assert.Equal(probe, fixture.highest, saved.HighestCategory)
				assert.Equal(probe, fixture.matches, saved.MatchedCategories)
				assert.Equal(probe, fixture.name == "truncated", saved.CoverageIncomplete)
			}, 2*time.Second, 10*time.Millisecond)
		})
	}
}

func TestModerationPendingEffectsRespectCurrentAuthorization(t *testing.T) {
	database := useProviderPluginDatabase(t)
	tables := []any{&model.Option{}, &model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{},
		&model.ContentModerationRiskEntry{}, &model.ContentModerationIncident{}, &model.ContentModerationSuspension{}}
	require.NoError(t, database.AutoMigrate(tables...))
	t.Cleanup(func() { require.NoError(t, database.Migrator().DropTable(tables...)) })
	previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk, previousOptions := model.ActiveModerationRiskControl().Err() == nil, common.OptionMap
	common.OptionMap = map[string]string{"EmailProvider": "fixture_without_delivery"}
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.Background()
		version, err := model.SaveModerationLogOnlyUsers(ctx, version, []int{})
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousInstances)}))
		common.OptionMap = previousOptions
	})
	const instanceID = "pending-effect-fixture"
	instance := request_plugin_setting.Instance{ID: instanceID, Plugin: "content-moderation", Name: "Review", Enabled: true, Global: true,
		Config: []byte(`{"auditMode":"observe","auditWorkers":1,"auditEmailOnHit":true,"auditAutoBanEnabled":false}`)}
	install := func(t *testing.T) {
		t.Helper()
		encoded, err := common.Marshal([]request_plugin_setting.Instance{instance})
		require.NoError(t, err)
		version, err = model.SaveRequestPluginConfig(t.Context(), version, string(encoded))
		require.NoError(t, err)
	}
	install(t)
	user := model.User{Username: "pending-review", Email: "reviewer@example.test", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AffCode: "pe1"}
	require.NoError(t, database.Create(&user).Error)
	newEvent := func(t *testing.T, id, mode, decision string) *ModerationAudit {
		t.Helper()
		ctx := context.WithValue(t.Context(), common.RequestIdKey, id)
		audit := newModerationAuditEvent(ctx, &instance, ModerationAuditRequest{Stage: "ingress", UserID: user.Id}, false)
		require.NotNil(t, audit)
		audit.event.Engine, audit.event.Mode, audit.event.Decision = "openai", mode, decision
		audit.event.Category = "violence"
		return audit
	}
	waitForIdle := func(t *testing.T) {
		t.Helper()
		require.Eventually(t, func() bool {
			observations, notices := moderationObservations.status(), moderationNotifications.status()
			return observations.Active+observations.Pending+notices.Active+notices.Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
	}
	setLogOnly := func(t *testing.T, listed bool) {
		t.Helper()
		users := []int{}
		if listed {
			users = append(users, user.Id)
		}
		var err error
		version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, users)
		require.NoError(t, err)
	}
	read := func(t *testing.T, id string) model.ContentModerationAudit {
		t.Helper()
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: id, Limit: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		return rows[0]
	}
	for _, fixture := range []struct {
		name, mode, decision, storedMode string
		listUser                         bool
	}{
		{"late-log-only-observation", "observe", model.ModerationAuditHit, "only_record", true},
		{"late-log-only-block", "enforce", model.ModerationAuditBlock, "enforce", true},
		{"delayed-block-after-pause", "enforce", model.ModerationAuditBlock, "enforce", false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			gate, release := context.WithCancel(t.Context())
			t.Cleanup(func() { release(); waitForIdle(t) })
			require.True(t, moderationObservations.enqueue(moderationJob{instance: instanceID, workers: 1, run: func(context.Context) { <-gate.Done() }}, 1))
			audit := newEvent(t, fixture.name, fixture.mode, fixture.decision)
			fingerprint := strings.Repeat("a", 64)
			audit.event.RiskHash = fingerprint
			audit.store(t.Context())
			require.Equal(t, 1, moderationObservations.status().Pending)
			if fixture.listUser {
				setLogOnly(t, true)
			} else {
				var err error
				version, err = model.SaveModerationRiskControl(t.Context(), version, false)
				require.NoError(t, err)
			}
			release()
			waitForIdle(t)
			saved := read(t, fixture.name)
			assert.Equal(t, fixture.decision, saved.Decision, "already issued decisions remain auditable")
			assert.Equal(t, fixture.storedMode, saved.Mode)
			assert.Empty(t, saved.RiskHash)
			assert.Nil(t, saved.ViolationCount)
			assert.Empty(t, saved.HitEmail)
			assert.False(t, saved.AutoDisabled)
			_, remembered, err := model.ContentModerationHistory(t.Context(), fingerprint, time.Now().Unix())
			require.NoError(t, err)
			assert.False(t, remembered)
			if fixture.listUser {
				setLogOnly(t, false)
			} else {
				version, err = model.SaveModerationRiskControl(t.Context(), version, true)
				require.NoError(t, err)
			}
		})
	}
	for _, change := range []string{"notice-recipient-became-log-only", "notice-switch-was-disabled"} {
		t.Run(change, func(t *testing.T) {
			gate, release := context.WithCancel(t.Context())
			t.Cleanup(func() { release(); waitForIdle(t) })
			for range 2 {
				require.True(t, moderationNotifications.enqueue(moderationJob{instance: instanceID, workers: 2, run: func(context.Context) { <-gate.Done() }}, 1))
			}
			audit := newEvent(t, change, "observe", model.ModerationAuditHit)
			audit.store(t.Context())
			require.EventuallyWithT(t, func(check *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: change, Limit: 1})
				if assert.NoError(check, err) && assert.Len(check, rows, 1) {
					assert.Equal(check, "queued", rows[0].HitEmail)
				}
				assert.Equal(check, 1, moderationNotifications.status().Pending)
			}, 5*time.Second, 10*time.Millisecond)
			if change == "notice-recipient-became-log-only" {
				setLogOnly(t, true)
			} else {
				instance.Config = []byte(`{"auditMode":"observe","auditWorkers":1,"auditEmailOnHit":false,"auditAutoBanEnabled":false}`)
				install(t)
			}
			release()
			waitForIdle(t)
			saved := read(t, change)
			assert.Equal(t, "not_sent", saved.HitEmail, "the revoked notice must not reach the email provider selector")
			assert.NotNil(t, saved.ViolationCount, "the incident already committed before the settings changed")
			setLogOnly(t, false)
		})
	}
}

func TestModerationQueueDoesNotSendWaitingInputAfterPause(t *testing.T) {
	require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}))
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	const instanceID, requestID = "pause-queue-fixture", "queued-audit-before-pause"
	const payloadBytes = 512 << 10
	previousBudget := moderationLargePayloadBudget
	moderationLargePayloadBudget = semaphore.NewWeighted(payloadBytes)
	t.Cleanup(func() { moderationLargePayloadBudget = previousBudget })
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	validated, err := plugin.ValidateConfig([]byte(`{"auditMode":"observe","auditWorkers":1,"auditRecordNonHits":true,"apiKey":"observation-test-key"}`))
	require.NoError(t, err)
	instance := request_plugin_setting.Instance{ID: instanceID, Name: "Fixture", Plugin: "content-moderation", Enabled: true, Global: true, Config: validated}
	load := func(instance request_plugin_setting.Instance) {
		encoded, err := common.Marshal([]request_plugin_setting.Instance{instance})
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(encoded)}))
	}
	load(instance)
	newAudit := func(ctx context.Context, id string) *ModerationAudit {
		ctx = context.WithValue(ctx, common.RequestIdKey, id)
		audit := NewModerationAudit(ctx, plugin, &instance, ModerationAuditRequest{Stage: "ingress", Model: "gpt-test", UserID: 71})
		require.NotNil(t, audit)
		t.Cleanup(func() {
			require.NoError(t, model.DB.Where("request_id = ?", id).Delete(&model.ContentModerationAudit{}).Error)
		})
		return audit
	}
	wait, release := context.WithCancel(t.Context())
	t.Cleanup(release)
	require.True(t, moderationObservations.enqueue(moderationJob{instance: instanceID, workers: 1, run: func(context.Context) {
		<-wait.Done()
	}}, 1))
	sent := make(chan struct{}, 1)
	prepare := func() func(context.Context, *request_plugin_setting.Instance) {
		return func(context.Context, *request_plugin_setting.Instance) { sent <- struct{}{} }
	}
	const countRejected = "large-input-count-limit"
	const bytesRejected = "large-input-byte-limit"
	require.True(t, moderationObservations.enqueue(moderationJob{instance: instanceID, workers: 1, bytes: 32, run: func(context.Context) {}}, 1))
	countLimit := newAudit(t.Context(), countRejected)
	countLimit.options.QueueLimit = 1
	assert.False(t, countLimit.EnqueueRetainedInput(payloadBytes, prepare))
	require.True(t, newAudit(t.Context(), requestID).EnqueueRetainedInput(payloadBytes, prepare), "a rejected job releases the reservation")
	assert.False(t, newAudit(t.Context(), bytesRejected).EnqueueRetainedInput(payloadBytes, func() func(context.Context, *request_plugin_setting.Instance) {
		t.Error("a job without byte capacity must not copy its input")
		return nil
	}))
	instance.Enabled = false
	load(instance)
	release()
	for _, expected := range []struct{ id, reason string }{{requestID, "settings_changed"}, {countRejected, "queue_full"}, {bytesRejected, "queue_full"}} {
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			var record model.ContentModerationAudit
			result := model.DB.Where("request_id = ?", expected.id).Limit(1).Find(&record)
			if assert.NoError(probe, result.Error) && assert.EqualValues(probe, 1, result.RowsAffected) {
				assert.Equal(probe, model.ModerationAuditSkipped, record.Decision)
				assert.Equal(probe, expected.reason, record.FailureClass)
			}
		}, 2*time.Second, 10*time.Millisecond)
	}
	assert.Empty(t, sent)
	require.Eventually(t, func() bool {
		status := moderationObservations.status()
		return status.Active == 0 && status.Pending == 0
	}, 2*time.Second, 10*time.Millisecond)
	instance.Enabled = true
	load(instance)
	first, finish := context.WithCancel(t.Context())
	t.Cleanup(finish)
	require.True(t, moderationObservations.enqueue(moderationJob{instance: instanceID, workers: 1, run: func(context.Context) {
		<-first.Done()
	}}, 1))
	riskControl, pause := context.WithCancel(t.Context())
	t.Cleanup(pause)
	auditContext, stop := WithModerationRiskControl(t.Context(), riskControl)
	t.Cleanup(stop)
	require.True(t, newAudit(auditContext, "queued-audit-before-master-pause").EnqueueRetainedInput(payloadBytes, prepare))
	pause()
	finish()
	require.Eventually(t, func() bool {
		status := moderationObservations.status()
		return status.Active == 0 && status.Pending == 0
	}, 2*time.Second, 10*time.Millisecond)
	assert.Empty(t, sent, "queued work cannot send input under a paused admission scope")
	require.True(t, newAudit(t.Context(), "large-input-after-resume").EnqueueRetainedInput(payloadBytes, prepare), "a paused job frees the whole payload budget")
	select {
	case <-sent:
	case <-time.After(2 * time.Second):
		t.Fatal("a new observation was not dispatched after re-enabling the audit")
	}
}
