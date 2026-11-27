package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/gorilla/websocket"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"gorm.io/gorm"
)

func TestPromptGuardDraftProbeRequiresBrowserSessionAndRedactsTheAudit(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "probe-test-session")
	require.NoError(t, err)
	admin := model.User{Username: "probe-test-admin", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "pb2"}
	require.NoError(t, model.DB.Create(&admin).Error)
	adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "probe-test-session")
	require.NoError(t, err)
	const secret = "fixture-probe-api-key"
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		assert.Equal(t, "Bearer "+secret, request.Header.Get("Authorization"))
		assert.Equal(t, "/v1/models", request.URL.Path)
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(writer, `{"error":"`+secret+`"}`)
	}))
	t.Cleanup(upstream.Close)
	probe := fmt.Sprintf(`{"draft":{"name":"fixture","url":%q,"urlMode":"base","key":%q}}`, upstream.URL, secret)
	const path = "/api/request_plugin/moderation/prompt_guard/probe"
	router := gin.New()
	router.POST(path, middleware.RootAuth(), ProbeContentModerationPromptGuard)
	call := func(payload, token string) *httptest.ResponseRecorder {
		recorded := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		router.ServeHTTP(recorded, request)
		return recorded
	}
	assert.Equal(t, http.StatusUnauthorized, call(probe, "").Code)
	assert.Equal(t, http.StatusForbidden, call(probe, adminSession.AccessToken).Code)
	assert.Equal(t, http.StatusBadRequest, call(`{"draft":{},"endpoint":"fixture"}`, browser.AccessToken).Code)
	assert.Equal(t, http.StatusBadRequest, call(strings.Replace(probe, `"base"`, `"invalid"`, 1), browser.AccessToken).Code)
	assert.Equal(t, http.StatusBadRequest, call(strings.ReplaceAll(probe, "fixture", strings.Repeat("x", 17<<10)), browser.AccessToken).Code)
	assert.Zero(t, calls.Load())
	response := call(probe, browser.AccessToken)
	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.EqualValues(t, 1, calls.Load())
	result := gjson.Get(response.Body.String(), "data")
	assert.True(t, result.Get("token_applied").Bool())
	assert.False(t, result.Get("ok").Bool())
	assert.Equal(t, "authentication_failed", result.Get("error_code").Str)
	assert.NotContains(t, response.Body.String(), secret)
	assert.NotContains(t, response.Body.String(), upstream.URL)
	var audit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND status = ?", "request_plugin.prompt_guard_probe", http.StatusOK).Take(&audit).Error)
	assert.False(t, audit.Success)
	encoded, err := common.Marshal(audit)
	require.NoError(t, err)
	assert.Contains(t, string(encoded), "authentication_failed")
	assert.NotContains(t, string(encoded), secret)
	assert.NotContains(t, string(encoded), upstream.URL)
}

func TestContentModerationStatusSeparatesSavedAndEffectiveModes(t *testing.T) {
	setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk := model.ActiveRequestPluginConfigRevision().RiskControlEnabled
	previousOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	t.Cleanup(func() {
		ctx := context.Background()
		version, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		version, err = model.SaveRequestPluginConfig(ctx, version, string(previous))
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		common.OptionMap = previousOptions
	})
	version, err := model.SaveRequestPluginConfig(t.Context(), 1, `[
		{"id":"legacy-default","name":"Default","plugin":"content-moderation","enabled":true,"config":{}},
		{"id":"observe","name":"Observer","plugin":"content-moderation","enabled":true,"config":{"auditMode":"observe"}},
		{"id":"mode-off","name":"Mode off","plugin":"content-moderation","enabled":true,"config":{"auditMode":"off"}},
		{"id":"disabled","name":"Disabled instance","plugin":"content-moderation","enabled":false,"config":{"auditMode":"enforce"}}
	]`)
	require.NoError(t, err)
	version, err = model.SaveModerationRiskControl(t.Context(), version, true)
	require.NoError(t, err)
	read := func(t *testing.T) []gjson.Result {
		t.Helper()
		response := httptest.NewRecorder()
		console, _ := gin.CreateTestContext(response)
		console.Request = httptest.NewRequest(http.MethodGet, "/api/request_plugin/moderation/status?runtime_only=1", nil)
		ContentModerationStatus(console)
		require.Equal(t, http.StatusOK, response.Code)
		instances := gjson.Get(response.Body.String(), "data.instances").Array()
		require.Len(t, instances, 4)
		return instances
	}
	instances := read(t)
	for index, expected := range []struct {
		saved, effective   string
		enabled, accepting bool
	}{
		{"enforce", "enforce", true, true},
		{"observe", "observe", true, true},
		{"off", "off", true, false},
		{"enforce", "off", false, false},
	} {
		instance := instances[index]
		assert.Equal(t, expected.saved, instance.Get("audit_mode").Str)
		assert.Equal(t, expected.effective, instance.Get("effective_audit_mode").Str)
		assert.True(t, instance.Get("enabled").Exists())
		assert.Equal(t, expected.enabled, instance.Get("enabled").Bool())
		assert.Equal(t, expected.accepting, instance.Get("observation.accepting").Bool())
	}
	t.Run("a configured audit without its plugin is unavailable", func(t *testing.T) {
		original := jsplugin.DefaultRegistry
		jsplugin.DefaultRegistry = jsplugin.NewRegistry()
		defer func() { jsplugin.DefaultRegistry = original }()
		instance := read(t)[1]
		assert.Equal(t, "observe", instance.Get("audit_mode").Str)
		assert.Equal(t, "unavailable", instance.Get("effective_audit_mode").Str)
		assert.False(t, instance.Get("observation.accepting").Bool())
	})
	_, err = model.SaveModerationRiskControl(t.Context(), version, false)
	require.NoError(t, err)
	paused := read(t)[1]
	assert.Equal(t, "observe", paused.Get("audit_mode").Str)
	assert.Equal(t, "off", paused.Get("effective_audit_mode").Str)
	assert.True(t, paused.Get("enabled").Bool(), "pausing the master switch does not rewrite the instance")
	assert.False(t, paused.Get("observation.accepting").Bool())
}

func TestSavedModerationProbeRequiresRootSessionAndCurrentSettings(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "saved-probe-session")
	require.NoError(t, err)
	admin := model.User{Username: "saved-probe-admin", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "spk"}
	require.NoError(t, model.DB.Create(&admin).Error)
	adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "saved-probe-session")
	require.NoError(t, err)
	previousOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		common.OptionMap = previousOptions
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	const secret = "saved-probe-fixture-key"
	const temporaryKey = "temporary-probe-fixture-key"
	const failedTemporaryKey = "failed-temporary-probe-fixture-key"
	const sampleText = "Sample input kept out of audit logs"
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		var body struct{ Input, Model string }
		assert.NoError(t, common.DecodeJson(request.Body, &body))
		if request.URL.Path == "/draft/v1/moderations" {
			assert.Equal(t, sampleText, body.Input)
			assert.Equal(t, "draft-auditor", body.Model)
			if request.Header.Get("Authorization") == "Bearer "+failedTemporaryKey {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			assert.Equal(t, "Bearer "+temporaryKey, request.Header.Get("Authorization"))
		} else {
			assert.Equal(t, "Bearer "+secret, request.Header.Get("Authorization"))
			assert.Equal(t, "/v1/moderations", request.URL.Path)
		}
		if body.Input == sampleText {
			_, _ = io.WriteString(writer, `{"model":"actual-fixture-model","results":[{"category_scores":{"violence":0.95}}]}`)
			return
		}
		assert.Equal(t, "hello", body.Input)
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(writer, `{"error":"fixture-private-upstream-detail"}`)
	}))
	t.Cleanup(upstream.Close)
	plugin, ok := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, ok)
	profile, err := plugin.ValidateConfig([]byte(fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q,"auditMode":"off","auditAutoBanEnabled":false,"auditBanThreshold":23,"auditBanHits":17}`, upstream.URL, secret)))
	require.NoError(t, err)
	const instanceID = "saved-probe-fixture"
	saved, err := common.Marshal(requestPluginInstancesRequest{ExpectedVersion: 1,
		Instances: []request_plugin_setting.Instance{{ID: instanceID, Name: "Saved fixture", Plugin: "content-moderation", Config: profile}}})
	require.NoError(t, err)
	const settingsPath = "/api/request_plugin/instances"
	const path = "/api/request_plugin/moderation/keys/probe"
	const samplePath = "/api/request_plugin/moderation/sample"
	const statusPath = "/api/request_plugin/moderation/status"
	router := gin.New()
	router.PUT(settingsPath, middleware.RootAuth(), UpdateRequestPluginInstances)
	router.GET(statusPath, middleware.RootAuth(), ContentModerationStatus)
	router.POST(path, middleware.RootAuth(), ProbeContentModerationKeys)
	router.POST(samplePath, middleware.RootAuth(), TestContentModerationSample)
	saveSettings := func(token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, settingsPath, strings.NewReader(string(saved)))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	assert.Equal(t, http.StatusForbidden, saveSettings(adminSession.AccessToken).Code)
	stored := saveSettings(browser.AccessToken)
	require.Equal(t, http.StatusOK, stored.Code, stored.Body.String())
	version := gjson.Get(stored.Body.String(), "data.config_version").Int()
	require.EqualValues(t, 2, version)
	storedInstances, _, err := model.ReadRequestPluginConfig(t.Context())
	require.NoError(t, err)
	require.Len(t, storedInstances, 1)
	storedProfile := gjson.ParseBytes(storedInstances[0].Config)
	assert.True(t, storedProfile.Get("auditAutoBanEnabled").Exists())
	assert.False(t, storedProfile.Get("auditAutoBanEnabled").Bool())
	assert.EqualValues(t, 23, storedProfile.Get("auditBanThreshold").Int())
	assert.Zero(t, storedProfile.Get("auditBanHits").Int(), "an older receiver must still see a disabled threshold")
	statusRequest := httptest.NewRequest(http.MethodGet, statusPath, nil)
	statusRequest.Header.Set("Authorization", "Bearer "+browser.AccessToken)
	status := httptest.NewRecorder()
	router.ServeHTTP(status, statusRequest)
	require.Equal(t, http.StatusOK, status.Code)
	policy := gjson.Get(status.Body.String(), "data.instances.0.automatic_suspension")
	assert.True(t, policy.Exists())
	assert.False(t, policy.Get("enabled").Bool())
	assert.EqualValues(t, 23, policy.Get("threshold").Int())
	observation := gjson.Get(status.Body.String(), "data.instances.0.observation")
	assert.False(t, observation.Get("accepting").Bool())
	assert.Zero(t, observation.Get("idle_workers").Int())
	assert.EqualValues(t, 4, observation.Get("worker_limit").Int())
	assert.EqualValues(t, 32768, observation.Get("queue_capacity").Int())
	assert.EqualValues(t, 1, gjson.Get(status.Body.String(), "data.instances.0.available_key_count").Int())
	assert.Equal(t, "off", gjson.Get(status.Body.String(), "data.instances.0.audit_mode").Str)
	assert.Equal(t, "off", gjson.Get(status.Body.String(), "data.instances.0.effective_audit_mode").Str)
	assert.True(t, gjson.Get(status.Body.String(), "data.can_poll_runtime").Bool())
	t.Run("runtime refresh uses only the active snapshot", func(t *testing.T) {
		previousDB := model.DB
		model.DB = nil
		defer func() { model.DB = previousDB }()
		recorder := httptest.NewRecorder()
		console, _ := gin.CreateTestContext(recorder)
		console.Request = httptest.NewRequest(http.MethodGet, statusPath+"?runtime_only=1", nil)
		ContentModerationStatus(console)
		require.Equal(t, http.StatusOK, recorder.Code)
		data := gjson.Get(recorder.Body.String(), "data")
		assert.True(t, data.Get("runtime_only").Bool())
		assert.Equal(t, instanceID, data.Get("instances.0.instance_id").Str)
		assert.Equal(t, "off", data.Get("instances.0.effective_audit_mode").Str)
		assert.Equal(t, gjson.Get(status.Body.String(), "data.active_config_version").Int(), data.Get("active_config_version").Int())
		assert.False(t, data.Get("expected_config_version").Exists())
		assert.False(t, data.Get("flagged_hash_count").Exists())
		assert.False(t, data.Get("prompt_guard_runtime").Exists())
		assert.NotContains(t, recorder.Body.String(), secret)
	})
	callPayload := func(route, token, payload string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, route, strings.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	call := func(route, token string, expectedVersion int64, node, prompt string) *httptest.ResponseRecorder {
		payload := fmt.Sprintf(`{"instance_id":%q,"expected_config_version":%d,"expected_node":%q,"prompt":%q}`, instanceID, expectedVersion, node, prompt)
		return callPayload(route, token, payload)
	}
	assert.Equal(t, http.StatusUnauthorized, call(path, "", version, common.NodeName, "").Code)
	assert.Equal(t, http.StatusForbidden, call(path, adminSession.AccessToken, version, common.NodeName, "").Code)
	assert.Equal(t, http.StatusConflict, call(path, browser.AccessToken, version+1, common.NodeName, "").Code)
	assert.Equal(t, http.StatusConflict, call(path, browser.AccessToken, version, common.NodeName+"-different", "").Code)
	assert.Equal(t, http.StatusForbidden, call(samplePath, adminSession.AccessToken, version, common.NodeName, sampleText).Code)
	assert.Equal(t, http.StatusConflict, call(samplePath, browser.AccessToken, version+1, common.NodeName, sampleText).Code)
	assert.Equal(t, http.StatusBadRequest, call(samplePath, browser.AccessToken, version, common.NodeName, " ").Code)
	assert.Zero(t, calls.Load())
	sample := call(samplePath, browser.AccessToken, version, common.NodeName, sampleText)
	require.Equal(t, http.StatusOK, sample.Code, sample.Body.String())
	assert.Equal(t, "no-store", sample.Header().Get("Cache-Control"))
	assert.True(t, gjson.Get(sample.Body.String(), "data.audit_result.flagged").Bool())
	assert.Equal(t, "actual-fixture-model", gjson.Get(sample.Body.String(), "data.audit_result.actual_engine_model").Str)
	assert.NotContains(t, sample.Body.String(), sampleText)
	assert.NotContains(t, sample.Body.String(), secret)
	var sampleAudit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND status = ?", "request_plugin.moderation_sample", http.StatusOK).Take(&sampleAudit).Error)
	assert.True(t, sampleAudit.Success, "a valid test verdict is a successful operation, not a real user rejection")
	serialized, err := common.Marshal(sampleAudit)
	require.NoError(t, err)
	assert.NotContains(t, string(serialized), sampleText)
	assert.NotContains(t, string(serialized), secret)
	t.Run("samples use draft settings without changing the saved credentials or runtime health", func(t *testing.T) {
		_, before := service.ModerationKeyHealth(storedInstances[0].Config)
		preview := func(id, token string, expected int64, draft string) *httptest.ResponseRecorder {
			payload := fmt.Sprintf(`{"instance_id":%q,"expected_config_version":%d,"expected_node":%q,"engine":"openai","prompt":%q,"draft_config":%s}`, id, expected, common.NodeName, sampleText, draft)
			return callPayload(samplePath, token, payload)
		}
		sameRoute := fmt.Sprintf(`{"baseUrl":%q,"openAIThresholds":[{"category":"violence","threshold":0.98}]}`, upstream.URL)
		otherRoute := fmt.Sprintf(`{"baseUrl":%q}`, upstream.URL+"/draft")
		const managed = `{"moderationProviderKeyBoxes":{"openai":"not-accepted"}}`
		assert.Equal(t, http.StatusForbidden, preview(instanceID, adminSession.AccessToken, version, sameRoute).Code)
		assert.Equal(t, http.StatusConflict, preview(instanceID, browser.AccessToken, version+1, sameRoute).Code)
		assert.Equal(t, http.StatusBadRequest, preview(instanceID, browser.AccessToken, version, managed).Code)
		changed := preview(instanceID, browser.AccessToken, version, otherRoute)
		require.Equal(t, http.StatusOK, changed.Code, changed.Body.String())
		assert.Equal(t, "no_usable_key", gjson.Get(changed.Body.String(), "data.status").Str)
		assert.EqualValues(t, 1, calls.Load(), "the saved credential must not reach a different endpoint")
		verdict := preview(instanceID, browser.AccessToken, version, sameRoute)
		require.Equal(t, http.StatusOK, verdict.Code, verdict.Body.String())
		assert.Equal(t, "ok", gjson.Get(verdict.Body.String(), "data.status").Str)
		assert.Equal(t, 0.98, gjson.Get(verdict.Body.String(), "data.audit_result.thresholds.violence").Float())
		assert.False(t, gjson.Get(verdict.Body.String(), "data.audit_result.flagged").Bool())
		explicit := fmt.Sprintf(`{"baseUrl":%q,"model":"draft-auditor","apiKey":%q,"apiKeys":[{"key":%q}]}`, upstream.URL+"/draft", failedTemporaryKey, temporaryKey)
		verdict = preview("", browser.AccessToken, version, explicit)
		require.Equal(t, http.StatusOK, verdict.Code, verdict.Body.String())
		assert.Equal(t, "ok", gjson.Get(verdict.Body.String(), "data.status").Str)
		assert.EqualValues(t, 2, gjson.Get(verdict.Body.String(), "data.key.slot").Int())
		assert.EqualValues(t, http.StatusUnauthorized, gjson.Get(verdict.Body.String(), "data.keys.0.status_code").Int())
		assert.Equal(t, "ok", gjson.Get(verdict.Body.String(), "data.keys.1.result").Str)
		assert.True(t, gjson.Get(verdict.Body.String(), "data.audit_result.flagged").Bool())
		assert.NotContains(t, verdict.Body.String(), temporaryKey)
		var draftAudit model.AuditLog
		require.NoError(t, model.LOG_DB.Where("action = ? AND status = ?", "request_plugin.moderation_sample", http.StatusOK).Last(&draftAudit).Error)
		encoded, err := common.Marshal(draftAudit)
		require.NoError(t, err)
		assert.True(t, gjson.GetBytes(encoded, "other.op.params.draft").Bool())
		for _, sensitive := range []string{sampleText, secret, failedTemporaryKey, temporaryKey, upstream.URL} {
			assert.NotContains(t, string(encoded), sensitive)
		}
		current, currentVersion, err := model.ReadRequestPluginConfig(t.Context())
		require.NoError(t, err)
		assert.Equal(t, version, currentVersion)
		assert.Equal(t, storedInstances, current)
		_, after := service.ModerationKeyHealth(storedInstances[0].Config)
		assert.Equal(t, before, after)
	})
	response := call(path, browser.AccessToken, version, common.NodeName, "")
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.EqualValues(t, 5, calls.Load(), "saved-key sample and connectivity checks do not retry")
	assert.EqualValues(t, http.StatusUnauthorized, gjson.Get(response.Body.String(), "data.keys.0.status_code").Int())
	assert.Equal(t, "0", gjson.Get(response.Body.String(), "data.keys.0.traffic.synchronous_ingress.total").Raw)
	status = httptest.NewRecorder()
	router.ServeHTTP(status, statusRequest.Clone(t.Context()))
	require.Equal(t, http.StatusOK, status.Code)
	assert.Equal(t, "0", gjson.Get(status.Body.String(), "data.instances.0.available_key_count").Raw)
	assert.NotContains(t, response.Body.String(), secret)
	assert.NotContains(t, response.Body.String(), upstream.URL)
	assert.NotContains(t, response.Body.String(), "fixture-private-upstream-detail")
	var audit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND status = ?", "request_plugin.moderation_keys_probe", http.StatusOK).Take(&audit).Error)
	assert.False(t, audit.Success)
	encoded, err := common.Marshal(audit)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), secret)
	assert.NotContains(t, string(encoded), upstream.URL)
	assert.NotContains(t, string(encoded), "fixture-private-upstream-detail")
}

func TestModerationProxyCatalogKeepsSecretsAndRoutesEachSavedEngine(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "proxy-catalog-session")
	require.NoError(t, err)
	admin := model.User{Username: "proxy-catalog-admin", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "mpx"}
	require.NoError(t, model.DB.Create(&admin).Error)
	adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "proxy-catalog-session")
	require.NoError(t, err)
	personalToken, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	previousOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if version, err := model.ReadRequestPluginConfigVersion(cleanup); err == nil {
			_, _ = model.SaveModerationProxyCatalog(cleanup, version, nil)
		}
		common.OptionMap = previousOptions
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	var originCalls, openAICalls, typeSafeCalls, rotatedCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originCalls.Add(1)
		writer.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(origin.Close)
	const proxyPassword = "fixture-private-proxy-password"
	const secondProxyPassword = "fixture-other-proxy-password"
	const rotatedProxyPassword = "fixture-rotated-proxy-password"
	proxyAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture-user:"+proxyPassword))
	secondAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture-user:"+secondProxyPassword))
	rotatedAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture-user:"+rotatedProxyPassword))
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.String() {
		case origin.URL + "/v1/moderations":
			if request.Header.Get("Proxy-Authorization") == rotatedAuthorization {
				rotatedCalls.Add(1)
			} else {
				openAICalls.Add(1)
				assert.Equal(t, proxyAuthorization, request.Header.Get("Proxy-Authorization"))
			}
			assert.Equal(t, "Bearer fixture-openai-key", request.Header.Get("Authorization"))
			_, _ = io.WriteString(writer, `{"model":"fixture-openai-model","results":[{"category_scores":{"violence":0.2}}]}`)
		case origin.URL + "/v1/systemone":
			typeSafeCalls.Add(1)
			assert.Equal(t, secondAuthorization, request.Header.Get("Proxy-Authorization"))
			assert.Equal(t, "Bearer fixture-typesafe-key", request.Header.Get("Authorization"))
			var payload struct {
				Model     string
				State     string
				Questions map[string]common.RawMessage
			}
			assert.NoError(t, common.DecodeJson(request.Body, &payload))
			assert.Len(t, payload.Questions, 13)
			if payload.State == "Review a draft with TypeSafe" {
				assert.Equal(t, "draft-jev-model", payload.Model)
			}
			answers := make(map[string]map[string]any, len(payload.Questions))
			for category := range payload.Questions {
				answers[category] = map[string]any{"type": "noul", "noul": 0.2}
			}
			body, err := common.Marshal(map[string]any{"model": "fixture-jev-model", "answers": answers})
			assert.NoError(t, err)
			_, _ = writer.Write(body)
		default:
			t.Error("the configured proxy received the wrong audit destination")
		}
	}))
	t.Cleanup(proxy.Close)
	proxyURL := strings.Replace(proxy.URL, "http://", "http://fixture-user:"+proxyPassword+"@", 1)
	secondProxyURL := strings.Replace(proxyURL, proxyPassword, secondProxyPassword, 1)
	const proxiesPath = "/api/request_plugin/moderation/proxies"
	const instancesPath = "/api/request_plugin/instances"
	const samplePath = "/api/request_plugin/moderation/sample"
	router := gin.New()
	router.GET(proxiesPath, middleware.RootAuth(), ListModerationProxies)
	router.PUT(proxiesPath, middleware.RootAuth(), SaveModerationProxies)
	router.PUT(instancesPath, middleware.RootAuth(), UpdateRequestPluginInstances)
	router.POST(samplePath, middleware.RootAuth(), TestContentModerationSample)
	call := func(method, path, token string, payload any) *httptest.ResponseRecorder {
		encoded, err := common.Marshal(payload)
		require.NoError(t, err)
		request := httptest.NewRequest(method, path, strings.NewReader(string(encoded)))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	updateCatalog := func(version int64, entries ...map[string]any) map[string]any {
		if entries == nil {
			entries = []map[string]any{}
		}
		return map[string]any{"proxies": entries, "expected_config_version": version}
	}
	const pastExpiry = int64(1700000000)
	create := updateCatalog(1, map[string]any{"name": "First audit proxy", "url": proxyURL},
		map[string]any{"name": "Second audit proxy", "url": secondProxyURL})
	assert.Equal(t, http.StatusUnauthorized, call(http.MethodGet, proxiesPath, "", nil).Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodPut, proxiesPath, adminSession.AccessToken, create).Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodPut, proxiesPath, personalToken, create).Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, proxiesPath, personalToken, nil).Code)
	created := call(http.MethodPut, proxiesPath, browser.AccessToken, create)
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())
	assert.Equal(t, "no-store", created.Header().Get("Cache-Control"))
	first := gjson.Get(created.Body.String(), "data.proxies.0.id").Str
	second := gjson.Get(created.Body.String(), "data.proxies.1.id").Str
	require.NotEmpty(t, first)
	require.NotEmpty(t, second)
	assert.NotEqual(t, first, second)
	assert.NotContains(t, created.Body.String(), proxyPassword)
	assert.NotContains(t, created.Body.String(), proxy.URL)
	assert.NotContains(t, created.Body.String(), "sealed_url")
	assert.False(t, gjson.Get(created.Body.String(), "data.proxies.0.expires_at").Exists())
	assert.Equal(t, http.StatusConflict, call(http.MethodPut, proxiesPath, browser.AccessToken, create).Code)
	assert.Error(t, model.UpdateOption(model.ModerationProxyCatalogOption, `[]`))
	priorCatalog, err := model.ReadContentModerationConfigSnapshot(t.Context())
	require.NoError(t, err)
	for index := range priorCatalog.Proxies {
		if priorCatalog.Proxies[index].ID == first {
			priorCatalog.Proxies[index].ExpiresAt = pastExpiry
		}
	}
	legacyCatalog, err := common.Marshal(priorCatalog.Proxies)
	require.NoError(t, err)
	require.NoError(t, model.DB.Model(&model.Option{}).Where(map[string]any{"key": model.ModerationProxyCatalogOption}).Update("value", string(legacyCatalog)).Error)
	require.NoError(t, model.LoadOptionsFromDatabase())

	const instanceID = "proxy-catalog-true"
	profile := fmt.Sprintf(`{"url":%q,"typeSafeUrl":%q,"apiKey":"fixture-openai-key","typeSafeApiKey":"fixture-typesafe-key","openAIProxyId":%q,"typeSafeProxyId":%q}`,
		origin.URL+"/v1/moderations", origin.URL+"/v1/systemone", first, second)
	instances := requestPluginInstancesRequest{ExpectedVersion: 2,
		Instances: []request_plugin_setting.Instance{{ID: instanceID, Name: "Audit fixture", Plugin: "content-moderation", Config: []byte(profile)}}}
	stored := call(http.MethodPut, instancesPath, browser.AccessToken, instances)
	require.Equal(t, http.StatusOK, stored.Code, stored.Body.String())
	assert.EqualValues(t, 3, gjson.Get(stored.Body.String(), "data.config_version").Int())
	assert.NotContains(t, stored.Body.String(), proxyPassword)
	legacyURL := gjson.Get(stored.Body.String(), "data.instances.0.config.openAIProxy").Str
	assert.NotEmpty(t, legacyURL)
	_, err = common.ParseProxyURLStrict(legacyURL)
	assert.Error(t, err, "a receiver that ignores the ID must not use direct mode")
	for _, catalogEdit := range []struct {
		payload map[string]any
		status  int
	}{
		{updateCatalog(2), http.StatusConflict},
		{updateCatalog(3), http.StatusConflict},
		{updateCatalog(3, map[string]any{"id": first, "name": "First", "url": "file:///invalid"}), http.StatusBadRequest},
	} {
		assert.Equal(t, catalogEdit.status, call(http.MethodPut, proxiesPath, browser.AccessToken, catalogEdit.payload).Code)
	}
	listed := call(http.MethodGet, proxiesPath, browser.AccessToken, nil)
	require.Equal(t, http.StatusOK, listed.Code)
	assert.True(t, gjson.Get(listed.Body.String(), "data.proxies.0.in_use").Bool())
	assert.True(t, gjson.Get(listed.Body.String(), "data.proxies.1.in_use").Bool(), "the inactive engine retains its reference")
	renamed := call(http.MethodPut, proxiesPath, browser.AccessToken, updateCatalog(3, map[string]any{"id": first, "name": "Renamed audit proxy"},
		map[string]any{"id": second, "name": "Second audit proxy"}))
	require.Equal(t, http.StatusOK, renamed.Code, renamed.Body.String())
	assert.Equal(t, first, gjson.Get(renamed.Body.String(), "data.proxies.0.id").Str)
	assert.Equal(t, "Renamed audit proxy", gjson.Get(renamed.Body.String(), "data.proxies.0.name").Str)
	assert.False(t, gjson.Get(renamed.Body.String(), "data.proxies.0.expires_at").Exists())
	persisted, err := model.ReadContentModerationConfigSnapshot(t.Context())
	require.NoError(t, err)
	assert.Equal(t, pastExpiry, persisted.Proxies[0].ExpiresAt, "retiring the expiration UI does not delete stored metadata")

	require.NoError(t, model.LoadOptionsFromDatabase())
	for _, engine := range []string{"openai", "typesafe"} {
		review := call(http.MethodPost, samplePath, browser.AccessToken, map[string]any{"instance_id": instanceID, "expected_config_version": 4,
			"expected_node": common.NodeName, "engine": engine, "prompt": "Review this fixture"})
		require.Equal(t, http.StatusOK, review.Code, review.Body.String())
		require.Equal(t, "ok", gjson.Get(review.Body.String(), "data.status").Str)
		assert.Equal(t, engine, gjson.Get(review.Body.String(), "data.engine").Str)
		assert.NotContains(t, review.Body.String(), proxyPassword)
	}
	assert.EqualValues(t, 1, openAICalls.Load())
	assert.EqualValues(t, 1, typeSafeCalls.Load())
	assert.Zero(t, originCalls.Load())
	draft := map[string]any{"engine": "typesafe", "typeSafeUrl": origin.URL + "/v1/systemone", "typeSafeModel": "draft-jev-model", "typeSafeProxyId": second}
	sample := call(http.MethodPost, samplePath, browser.AccessToken, map[string]any{"instance_id": instanceID, "expected_config_version": 4,
		"expected_node": common.NodeName, "engine": "typesafe", "prompt": "Review a draft with TypeSafe", "draft_config": draft})
	require.Equal(t, http.StatusOK, sample.Code, sample.Body.String())
	require.Equal(t, "ok", gjson.Get(sample.Body.String(), "data.status").Str)
	assert.Equal(t, "fixture-jev-model", gjson.Get(sample.Body.String(), "data.audit_result.actual_engine_model").Str)
	draft["typeSafeProxyId"] = first
	sample = call(http.MethodPost, samplePath, browser.AccessToken, map[string]any{"instance_id": instanceID, "expected_config_version": 4,
		"expected_node": common.NodeName, "engine": "typesafe", "prompt": "Review a draft with TypeSafe", "draft_config": draft})
	require.Equal(t, http.StatusOK, sample.Code, sample.Body.String())
	assert.Equal(t, "no_usable_key", gjson.Get(sample.Body.String(), "data.status").Str)
	assert.EqualValues(t, 2, typeSafeCalls.Load(), "a saved credential is bound to its proxy selection as well as its endpoint")
	assert.Zero(t, originCalls.Load())
	records, err := model.ReadRequestPluginConfigSnapshot(t.Context())
	require.NoError(t, err)
	require.Len(t, records.Proxies, 2)
	assert.NotEqual(t, records.Proxies[0].SealedURL, records.Proxies[1].SealedURL)
	assert.False(t, slices.ContainsFunc(records.Proxies, func(proxy model.ModerationProxy) bool { return strings.Contains(proxy.SealedURL, proxyPassword) }))
	var audit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ?", "request_plugin.moderation_proxies_updated").Take(&audit).Error)
	serialized, err := common.Marshal(audit)
	require.NoError(t, err)
	assert.NotContains(t, string(serialized), proxyPassword)
	assert.NotContains(t, string(serialized), proxy.URL)
	assert.NotContains(t, string(serialized), records.Proxies[0].SealedURL)

	plugin, ok := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, ok)
	missing := strings.Replace(profile, first, "fc859ef2-555e-41cc-be9e-6bbc443ed9bb", 1)
	instances.ExpectedVersion, instances.Instances[0].Config = 4, []byte(missing)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodPut, instancesPath, browser.AccessToken, instances).Code)
	result, err := service.RunSavedModerationSample(t.Context(), plugin, []byte(missing), "openai", service.ModerationSample{Prompt: "Review this fixture"})
	require.NoError(t, err)
	assert.Equal(t, "configuration_error", result.Status)
	assert.Zero(t, originCalls.Load(), "a missing reference must not select an alternate proxy or connect directly")
	assert.EqualValues(t, 1, openAICalls.Load())
	beforeRotation := service.RequestPluginFetcher(plugin, records.Instances[0].Config)
	rotate := updateCatalog(4, map[string]any{"id": first, "name": "Renamed audit proxy", "url": strings.Replace(proxyURL, proxyPassword, rotatedProxyPassword, 1)},
		map[string]any{"id": second, "name": "Second audit proxy"})
	rotated := call(http.MethodPut, proxiesPath, browser.AccessToken, rotate)
	require.Equal(t, http.StatusOK, rotated.Code, rotated.Body.String())
	assert.Equal(t, first, gjson.Get(rotated.Body.String(), "data.proxies.0.id").Str)
	assert.True(t, gjson.Get(rotated.Body.String(), "data.proxies.0.in_use").Bool())
	assert.False(t, gjson.Get(rotated.Body.String(), "data.proxies.0.expired").Bool())
	assert.False(t, gjson.Get(rotated.Body.String(), "data.proxies.0.expires_at").Exists())
	assert.False(t, gjson.Get(rotated.Body.String(), "data.proxies.1.expires_at").Exists())
	assert.NotContains(t, rotated.Body.String(), rotatedProxyPassword)
	var rotationAudit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ?", "request_plugin.moderation_proxies_updated").Order("id DESC").Take(&rotationAudit).Error)
	serialized, err = common.Marshal(rotationAudit)
	require.NoError(t, err)
	assert.NotContains(t, string(serialized), rotatedProxyPassword)
	auditRequest := jsplugin.FetchRequest{Hook: "ingress", URL: origin.URL + "/v1/moderations", Method: http.MethodPost, Body: `{"input":"Delayed fixture"}`}
	_, err = beforeRotation(t.Context(), auditRequest)
	require.ErrorContains(t, err, "saved moderation proxy unavailable")
	review := call(http.MethodPost, samplePath, browser.AccessToken, map[string]any{"instance_id": instanceID, "expected_config_version": 5,
		"expected_node": common.NodeName, "engine": "openai", "prompt": "Review after rotation"})
	require.Equal(t, http.StatusOK, review.Code, review.Body.String())
	assert.Equal(t, "ok", gjson.Get(review.Body.String(), "data.status").Str)
	assert.EqualValues(t, 1, rotatedCalls.Load())
	stale := service.RequestPluginFetcher(plugin, records.Instances[0].Config)
	unbound := call(http.MethodPut, instancesPath, browser.AccessToken, requestPluginInstancesRequest{ExpectedVersion: 5, Instances: []request_plugin_setting.Instance{}})
	require.Equal(t, http.StatusOK, unbound.Code, unbound.Body.String())
	removed := call(http.MethodPut, proxiesPath, browser.AccessToken, updateCatalog(6))
	require.Equal(t, http.StatusOK, removed.Code, removed.Body.String())
	_, err = stale(t.Context(), auditRequest)
	require.ErrorContains(t, err, "saved moderation proxy unavailable")
	assert.EqualValues(t, 1, openAICalls.Load(), "a delayed attempt must not reuse a removed destination")
	assert.EqualValues(t, 1, rotatedCalls.Load())
	assert.Zero(t, originCalls.Load())
}

func TestModerationAuditDeleteRequiresTheSameSessionAndSnapshot(t *testing.T) {
	setupTaskPluginControllerTest(t)
	previousLogDB := model.LOG_DB
	previousRedis := common.RedisEnabled
	model.LOG_DB = model.DB
	common.RedisEnabled = false
	t.Cleanup(func() { model.LOG_DB, common.RedisEnabled = previousLogDB, previousRedis })
	require.NoError(t, model.DB.AutoMigrate(&model.User{}, &model.AuditLog{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}))
	now := time.Now().Unix()
	row := model.ContentModerationAudit{EventKey: "first-delete-fixture", RequestID: "first", InstanceID: "guard", Engine: "prompt_guard",
		Decision: model.ModerationAuditFlag, CreatedAt: now - 10, ExpiresAt: now + 3600,
		ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{UserEmail: "saved-review@example.test"}}
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &row))
	filter := fmt.Sprintf(`{"start":%d,"end":%d,"engine":"prompt_guard","search":"  SAVED-REVIEW  "}`, now-120, now)
	identity := model.AuthSessionIdentity{UserID: 41, SessionID: "root-fixture-session", UserAuthVersion: 1, SessionVersion: 1}
	call := func(handler gin.HandlerFunc, body string, actor model.AuthSessionIdentity) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		requestContext, _ := gin.CreateTestContext(recorder)
		requestContext.Request = httptest.NewRequest(http.MethodPost, "/api/request_plugin/moderation/audits", strings.NewReader(body))
		requestContext.Request.Header.Set("Content-Type", "application/json")
		requestContext.Set("role", common.RoleRootUser)
		requestContext.Set("id", actor.UserID)
		requestContext.Set("session_id", actor.SessionID)
		requestContext.Set("auth_version", actor.UserAuthVersion)
		requestContext.Set("session_version", actor.SessionVersion)
		handler(requestContext)
		return recorder
	}
	assert.Equal(t, http.StatusBadRequest, call(PreviewModerationAuditDelete, `{"engine":"prompt_guard"}`, identity).Code)
	assert.Equal(t, http.StatusForbidden, call(PreviewModerationAuditDelete, filter, model.AuthSessionIdentity{}).Code)
	preview := call(PreviewModerationAuditDelete, filter, identity)
	require.Equal(t, http.StatusOK, preview.Code, preview.Body.String())
	data := gjson.Get(preview.Body.String(), "data")
	require.EqualValues(t, 1, data.Get("matched_count").Int())
	assert.Equal(t, "SAVED-REVIEW", data.Get("filter_summary.search").Str)
	maxID, binding, token := data.Get("snapshot_max_id").Int(), data.Get("filter_hash").Str, data.Get("confirmation_token").Str
	require.NotEmpty(t, token)
	request := func(filters, confirmation string, confirm bool) string {
		return fmt.Sprintf(`{"filter":%s,"filter_hash":%q,"snapshot_max_id":%d,"confirmation_token":%q,"confirm":%t}`, filters, binding, maxID, confirmation, confirm)
	}
	for _, fixture := range []struct {
		name   string
		body   string
		actor  model.AuthSessionIdentity
		status int
	}{
		{"missing confirmation", request(filter, token, false), identity, http.StatusBadRequest},
		{"changed filter", request(strings.Replace(filter, "prompt_guard", "openai", 1), token, true), identity, http.StatusConflict},
		{"search removed to widen the deletion", request(strings.Replace(filter, `,"search":"  SAVED-REVIEW  "`, "", 1), token, true), identity, http.StatusConflict},
		{"tampered token", request(filter, token+"a", true), identity, http.StatusConflict},
		{"another root session", request(filter, token, true), model.AuthSessionIdentity{UserID: identity.UserID, SessionID: "other", UserAuthVersion: 1, SessionVersion: 1}, http.StatusConflict},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			response := call(DeleteModerationAuditsByFilter, fixture.body, fixture.actor)
			assert.Equal(t, fixture.status, response.Code, response.Body.String())
		})
	}
	claims := moderationDeleteClaims{FilterHash: binding, SnapshotMaxID: int(maxID), AsOf: now, ConfigVersion: 1, ExpiresAt: now - 1}
	raw, err := common.Marshal(claims)
	require.NoError(t, err)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	expired := payload + "." + moderationDeleteSignature(identity, payload)
	assert.Equal(t, http.StatusConflict, call(DeleteModerationAuditsByFilter, request(filter, expired, true), identity).Code)
	last := row
	last.ID, last.EventKey, last.RequestID = 0, "another-delete-fixture", "later"
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &last))
	response := call(DeleteModerationAuditsByFilter, request(filter, token, true), identity)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.EqualValues(t, 1, gjson.Get(response.Body.String(), "data.deleted_events").Int())
	response = call(DeleteModerationAuditsByFilter, request(filter, token, true), identity)
	require.Equal(t, http.StatusOK, response.Code)
	assert.Zero(t, gjson.Get(response.Body.String(), "data.deleted_events").Int())
	require.NoError(t, model.DB.First(&model.ContentModerationAudit{}, last.ID).Error)

	preview = call(PreviewModerationAuditDelete, filter, identity)
	require.Equal(t, http.StatusOK, preview.Code)
	data = gjson.Get(preview.Body.String(), "data")
	require.EqualValues(t, 1, data.Get("matched_count").Int())
	maxID, binding, token = data.Get("snapshot_max_id").Int(), data.Get("filter_hash").Str, data.Get("confirmation_token").Str
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	require.NoError(t, model.DB.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", fmt.Sprint(version+1)).Error)
	response = call(DeleteModerationAuditsByFilter, request(filter, token, true), identity)
	assert.Equal(t, http.StatusConflict, response.Code, "a changed retention policy requires a new preview")
	require.NoError(t, model.DB.First(&model.ContentModerationAudit{}, last.ID).Error)
}

func TestModerationAuditSearchUsesSavedEmailAndRequiresRootSession(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	session, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "audit-search-fixture")
	require.NoError(t, err)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	admin := model.User{Username: "audit-search-admin", Email: "current@example.test", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "asr"}
	require.NoError(t, model.DB.Create(&admin).Error)
	adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "audit-search-admin")
	require.NoError(t, err)
	now := time.Now().Unix()
	event := model.ContentModerationAudit{EventKey: "search-fixture", RequestID: "search-fixture", UserID: admin.Id, InstanceID: "fixture",
		Engine: "typesafe", Stage: "ingress", Mode: "observe", Decision: model.ModerationAuditHit, CreatedAt: now, ExpiresAt: now + 3600,
		ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{UserEmail: "historic@example.test"}}
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
	const path = "/api/request_plugin/moderation/audits"
	router := gin.New()
	router.GET(path, middleware.RootAuth(), ListContentModerationAudits)
	router.POST(path+"/search", middleware.RootAuth(), SearchContentModerationAudits)
	call := func(credential, search, stage string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, path+"/search", strings.NewReader(fmt.Sprintf(`{"search":%q,"stage":%q}`, search, stage)))
		request.Header.Set("Content-Type", "application/json")
		if credential != "" {
			request.Header.Set("Authorization", "Bearer "+credential)
		}
		router.ServeHTTP(recorder, request)
		return recorder
	}
	const term = "HISTORIC@"
	for _, denied := range []struct {
		credential string
		status     int
	}{{"", http.StatusUnauthorized}, {pat, http.StatusForbidden}, {adminSession.AccessToken, http.StatusForbidden}} {
		response := call(denied.credential, term, "")
		assert.Equal(t, denied.status, response.Code)
		assert.NotContains(t, response.Body.String(), event.UserEmail)
	}
	assert.Equal(t, http.StatusBadRequest, call(session.AccessToken, " ", "").Code)
	matched := call(session.AccessToken, " "+term+" ", "")
	require.Equal(t, http.StatusOK, matched.Code, matched.Body.String())
	assert.Equal(t, "no-store", matched.Header().Get("Cache-Control"))
	assert.Equal(t, event.UserEmail, gjson.Get(matched.Body.String(), "data.items.0.user_email").Str)
	assert.Equal(t, "enabled", gjson.Get(matched.Body.String(), "data.items.0.user_status").Str)
	assert.Equal(t, event.RequestID, gjson.Get(matched.Body.String(), "data.items.0.request_id").Str)
	require.NoError(t, model.DB.Model(&admin).Update("status", common.UserStatusDisabled).Error)
	updated := call(session.AccessToken, term, "")
	require.Equal(t, http.StatusOK, updated.Code)
	assert.Equal(t, "disabled", gjson.Get(updated.Body.String(), "data.items.0.user_status").Str)
	assert.Equal(t, event.UserEmail, gjson.Get(updated.Body.String(), "data.items.0.user_email").Str)
	currentEmail := call(session.AccessToken, "current@", "")
	require.Equal(t, http.StatusOK, currentEmail.Code)
	assert.Equal(t, "[]", gjson.Get(currentEmail.Body.String(), "data.items").Raw)
	for _, stage := range []string{"first_turn", "subsequent_turn"} {
		turn := event
		turn.ID, turn.EventKey, turn.RequestID = 0, "search-"+stage, "search-"+stage
		turn.Stage, turn.Engine = stage, service.PromptGuardEngine
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &turn))
	}
	for _, stage := range []string{"ingress", "first_turn", "subsequent_turn"} {
		filtered := call(session.AccessToken, term, stage)
		require.Equal(t, http.StatusOK, filtered.Code, filtered.Body.String())
		assert.EqualValues(t, 1, gjson.Get(filtered.Body.String(), "data.items.#").Int())
		assert.Equal(t, stage, gjson.Get(filtered.Body.String(), "data.items.0.stage").Str)
		listed := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path+"?stage="+stage, nil)
		request.Header.Set("Authorization", "Bearer "+session.AccessToken)
		router.ServeHTTP(listed, request)
		require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
		assert.EqualValues(t, 1, gjson.Get(listed.Body.String(), "data.items.#").Int())
		assert.Equal(t, stage, gjson.Get(listed.Body.String(), "data.items.0.stage").Str)
	}
	var operation model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND success = ?", "request_plugin.audit_records_searched", true).Take(&operation).Error)
	encoded, err := common.Marshal(operation)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), term)
	assert.NotContains(t, string(encoded), event.UserEmail)
	assert.NotContains(t, string(encoded), session.AccessToken)
}

func TestModerationAuditGroupsResultsForListSearchAndDeletion(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	session, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "audit-result-fixture")
	require.NoError(t, err)
	previousSecret := common.CryptoSecret
	common.CryptoSecret = "audit-result-fixture-signing-key"
	t.Cleanup(func() { common.CryptoSecret = previousSecret })
	now := time.Now().Unix()
	const group = "review-result-fixture"
	fixtures := []struct {
		id, engine, decision, mode, failure string
		protected                           bool
	}{
		{id: "provider-decision", engine: "openai", decision: model.ModerationAuditBlock, mode: "enforce"},
		{id: "keyword-decision", engine: "openai", decision: model.ModerationAuditBlock, mode: "enforce", protected: true},
		{id: "history-decision", engine: "typesafe", decision: model.ModerationAuditHistory, mode: "observe"},
		{id: "record-only-history", engine: "typesafe", decision: model.ModerationAuditHistory, mode: "only_record"},
		{id: "observation", engine: "typesafe", decision: model.ModerationAuditHit, mode: "observe"},
		{id: "upstream-refusal", engine: "openai", decision: model.ModerationAuditCyberPolicy, mode: "post_upstream"},
		{id: "guard-flag", engine: service.PromptGuardEngine, decision: model.ModerationAuditFlag, mode: "async_audit"},
		{id: "old-length-rejection", engine: "typesafe", decision: model.ModerationAuditBlock, mode: "enforce", failure: "input_too_long"},
		{id: "allowed", engine: "openai", decision: model.ModerationAuditPass, mode: "enforce"},
		{id: "unavailable", engine: "openai", decision: model.ModerationAuditFailure, mode: "enforce", failure: "audit_failed"},
		{id: "other-group", engine: "openai", decision: model.ModerationAuditBlock, mode: "enforce"},
	}
	for _, fixture := range fixtures {
		event := model.ContentModerationAudit{EventKey: fixture.id, RequestID: fixture.id, UserID: root.Id, Engine: fixture.engine,
			Stage: "ingress", Mode: fixture.mode, Decision: fixture.decision, FailureClass: fixture.failure, AutoDisabled: fixture.protected,
			CreatedAt: now - 10, ExpiresAt: now + 3600,
			ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{GroupName: group, UserEmail: "review@example.test"}}
		if fixture.id == "other-group" {
			event.GroupName = "excluded-fixture"
		}
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
	}
	const path = "/api/request_plugin/moderation/audits"
	routes := gin.New()
	routes.GET(path, middleware.RootAuth(), ListContentModerationAudits)
	routes.POST(path+"/search", middleware.RootAuth(), SearchContentModerationAudits)
	routes.POST(path+"/delete-preview", middleware.RootAuth(), PreviewModerationAuditDelete)
	routes.POST(path+"/delete-by-filter", middleware.RootAuth(), DeleteModerationAuditsByFilter)
	call := func(method, endpoint, body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+session.AccessToken)
		request.Header.Set("Content-Type", "application/json")
		routes.ServeHTTP(recorder, request)
		return recorder
	}
	for _, scenario := range []struct {
		decision string
		want     []string
	}{
		{"hit", []string{"provider-decision", "keyword-decision", "history-decision", "record-only-history", "observation", "upstream-refusal", "guard-flag"}},
		{"local_block", []string{"provider-decision", "keyword-decision", "history-decision"}},
		{"audit_error", []string{"old-length-rejection", "upstream-refusal", "unavailable"}},
		{"blocked", []string{"provider-decision", "keyword-decision", "old-length-rejection"}},
		{"hash_block", []string{"history-decision", "record-only-history"}},
		{"allowed", []string{"allowed"}},
		{"error", []string{"unavailable"}},
	} {
		t.Run(scenario.decision, func(t *testing.T) {
			query := url.Values{"decision": {scenario.decision}, "group_name": {group}}
			listed := call(http.MethodGet, path+"?"+query.Encode(), "")
			require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
			searched := call(http.MethodPost, path+"/search", fmt.Sprintf(`{"decision":%q,"group_name":%q,"search":"REVIEW@"}`, scenario.decision, group))
			require.Equal(t, http.StatusOK, searched.Code, searched.Body.String())
			for _, response := range []*httptest.ResponseRecorder{listed, searched} {
				items := gjson.GetBytes(response.Body.Bytes(), "data.items.#.request_id").Array()
				ids := make([]string, 0, len(items))
				for _, item := range items {
					ids = append(ids, item.Str)
				}
				assert.ElementsMatch(t, scenario.want, ids)
			}
		})
	}
	assert.Equal(t, http.StatusBadRequest, call(http.MethodGet, path+"?decision=unknown", "").Code)
	filter := fmt.Sprintf(`{"start":%d,"end":%d,"group_name":%q,"decision":"local_block"}`, now-60, now, group)
	preview := call(http.MethodPost, path+"/delete-preview", filter)
	require.Equal(t, http.StatusOK, preview.Code, preview.Body.String())
	snapshot := gjson.GetBytes(preview.Body.Bytes(), "data")
	assert.EqualValues(t, 2, snapshot.Get("matched_count").Int())
	assert.Equal(t, "local_block", snapshot.Get("filter_summary.decision").Str)
	confirm := func(scope string) *httptest.ResponseRecorder {
		return call(http.MethodPost, path+"/delete-by-filter", fmt.Sprintf(`{"filter":%s,"snapshot_max_id":%d,"filter_hash":%q,"confirmation_token":%q,"confirm":true}`,
			scope, snapshot.Get("snapshot_max_id").Int(), snapshot.Get("filter_hash").Str, snapshot.Get("confirmation_token").Str))
	}
	assert.Equal(t, http.StatusConflict, confirm(strings.Replace(filter, "local_block", "hit", 1)).Code)
	deleted := confirm(filter)
	require.Equal(t, http.StatusOK, deleted.Code, deleted.Body.String())
	assert.EqualValues(t, 2, gjson.GetBytes(deleted.Body.Bytes(), "data.deleted_events").Int())
	var kept []string
	require.NoError(t, model.DB.Model(&model.ContentModerationAudit{}).Pluck("request_id", &kept).Error)
	assert.ElementsMatch(t, []string{"keyword-decision", "record-only-history", "observation", "upstream-refusal", "guard-flag", "old-length-rejection", "allowed", "unavailable", "other-group"}, kept)

	t.Run("counted pages sort by occurrence and keep filters", func(t *testing.T) {
		const pagedGroup = "chronological-review-fixture"
		for _, fixture := range []struct {
			requestID string
			age       int64
			expired   bool
			protected bool
			email     string
		}{
			{"newest-inserted-first", 10, false, false, "match@example.test"},
			{"late-old-result", 30, false, false, "match@example.test"},
			{"same-second-higher-id", 10, false, false, "match@example.test"},
			{"expired-result", 40, true, false, "match@example.test"},
			{"protected-expired-result", 50, true, true, "different@example.test"},
		} {
			event := model.ContentModerationAudit{EventKey: fixture.requestID, RequestID: fixture.requestID, UserID: root.Id,
				Engine: "typesafe", Stage: "ingress", Mode: "observe", Decision: model.ModerationAuditHit,
				CreatedAt: now - fixture.age, ExpiresAt: now + 3600, AutoDisabled: fixture.protected,
				ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{GroupName: pagedGroup, UserEmail: fixture.email}}
			if fixture.expired {
				event.ExpiresAt = now - 1
			}
			require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
		}
		requestIDs := func(response *httptest.ResponseRecorder) []string {
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			ids := make([]string, 0)
			for _, item := range gjson.GetBytes(response.Body.Bytes(), "data.items.#.request_id").Array() {
				ids = append(ids, item.Str)
			}
			return ids
		}
		query := "?group_name=" + pagedGroup + "&decision=hit"
		first := call(http.MethodGet, path+query+"&page=1&page_size=2", "")
		assert.Equal(t, []string{"same-second-higher-id", "newest-inserted-first"}, requestIDs(first))
		assert.EqualValues(t, 4, gjson.GetBytes(first.Body.Bytes(), "data.total").Int())
		assert.EqualValues(t, 1, gjson.GetBytes(first.Body.Bytes(), "data.page").Int())
		assert.EqualValues(t, 2, gjson.GetBytes(first.Body.Bytes(), "data.page_size").Int())
		assert.Equal(t, "no-store", first.Header().Get("Cache-Control"))
		last := call(http.MethodGet, path+query+"&page=5&page_size=2", "")
		assert.Equal(t, []string{"late-old-result", "protected-expired-result"}, requestIDs(last))
		assert.EqualValues(t, 2, gjson.GetBytes(last.Body.Bytes(), "data.page").Int())
		assert.EqualValues(t, 4, gjson.GetBytes(last.Body.Bytes(), "data.total").Int())
		searched := call(http.MethodPost, path+"/search", `{"group_name":"`+pagedGroup+`","decision":"hit","search":"MATCH@","page":2,"page_size":2}`)
		assert.Equal(t, []string{"late-old-result"}, requestIDs(searched))
		assert.EqualValues(t, 3, gjson.GetBytes(searched.Body.Bytes(), "data.total").Int())
		assert.EqualValues(t, 2, gjson.GetBytes(searched.Body.Bytes(), "data.page").Int())
		empty := call(http.MethodGet, path+query+"&page=10&request_id=not-present", "")
		assert.Empty(t, requestIDs(empty))
		assert.EqualValues(t, 1, gjson.GetBytes(empty.Body.Bytes(), "data.page").Int())
		assert.EqualValues(t, 20, gjson.GetBytes(empty.Body.Bytes(), "data.page_size").Int())
		assert.Equal(t, "0", gjson.GetBytes(empty.Body.Bytes(), "data.total").Raw)
		legacy := call(http.MethodGet, path+query+"&limit=1", "")
		assert.Equal(t, []string{"protected-expired-result"}, requestIDs(legacy))
		assert.Positive(t, gjson.GetBytes(legacy.Body.Bytes(), "data.next_before_id").Int())
		assert.False(t, gjson.GetBytes(legacy.Body.Bytes(), "data.total").Exists())
		for _, invalid := range []string{"&page=0", "&page=1&page_size=101", "&page=2&before_id=1", "&page=2&limit=10"} {
			assert.Equal(t, http.StatusBadRequest, call(http.MethodGet, path+query+invalid, "").Code, invalid)
		}
	})
}

func TestPromptGuardJobListExposesSafeLifecycleMetadata(t *testing.T) {
	setupTaskPluginControllerTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.PromptGuardJob{}))
	store := func(requestID string, state model.PromptGuardJobState) model.PromptGuardJob {
		job := model.PromptGuardJob{RequestID: requestID, InstanceID: "guard", InstanceName: "Guard", State: state, EventKey: "internal-key-" + requestID,
			ConfigHash: "internal-config-hash", Attempts: 2, ClaimVersion: 7, PayloadBytes: 42, PayloadExpiresAt: 1682000000, CreatedAt: 1681999000,
			PromptGuardRequestMetadata: model.PromptGuardRequestMetadata{GuardProtocol: "typesafe_systemone", GuardTransport: "http", GuardPromptLength: 19, GuardMessageCount: 3}}
		require.NoError(t, model.DB.Create(&job).Error)
		return job
	}
	first := store("one", model.PromptGuardJobFailed)
	second := store("two", model.PromptGuardJobFailed)
	store("running", model.PromptGuardJobProcessing)
	list := func(query string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		requestContext, _ := gin.CreateTestContext(response)
		requestContext.Request = httptest.NewRequest(http.MethodGet, "/api/request_plugin/moderation/prompt_guard/jobs?"+query, nil)
		ListPromptGuardJobs(requestContext)
		return response
	}
	invalid := list("state=unknown")
	require.Equal(t, http.StatusBadRequest, invalid.Code)
	response := list("state=failed&limit=1")
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.EqualValues(t, second.ID, gjson.Get(response.Body.String(), "data.items.0.id").Int())
	assert.EqualValues(t, second.ID, gjson.Get(response.Body.String(), "data.next_before_id").Int())
	assert.Equal(t, "typesafe_systemone", gjson.Get(response.Body.String(), "data.items.0.guard_protocol").Str)
	assert.EqualValues(t, 19, gjson.Get(response.Body.String(), "data.items.0.guard_prompt_length").Int())
	assert.EqualValues(t, 3, gjson.Get(response.Body.String(), "data.items.0.guard_message_count").Int())
	for _, name := range []string{"event_key", "config_hash", "claim_version", "payload_bytes", "payload_expires_at", "internal-key", "internal-config-hash"} {
		assert.NotContains(t, response.Body.String(), name)
	}
	response = list(fmt.Sprintf("state=failed&limit=1&before_id=%d", second.ID))
	require.Equal(t, http.StatusOK, response.Code)
	assert.EqualValues(t, first.ID, gjson.Get(response.Body.String(), "data.items.0.id").Int())
	assert.Zero(t, gjson.Get(response.Body.String(), "data.next_before_id").Int())
}

func TestModerationRiskHashManagementPreservesRecordsAndRequiresARootSession(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.ContentModerationRiskEntry{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "risk-hash-fixture")
	require.NoError(t, err)
	other, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "another-risk-hash-session")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(browser.AccessToken)
	require.NoError(t, err)
	twoFA := model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}
	require.NoError(t, model.DB.Create(&twoFA).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	fingerprint, orphan := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	now := time.Now().Unix()
	event := model.ContentModerationAudit{EventKey: "fingerprint-fixture", RequestID: "fingerprint-fixture", InstanceID: "fixture-instance",
		Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: model.ModerationAuditBlock, Category: "violence", RiskHash: fingerprint,
		CreatedAt: now, ExpiresAt: now + 3600, InputExcerpt: "retained excerpt"}
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
	require.NoError(t, model.DB.Create(&model.ContentModerationRiskEntry{Fingerprint: orphan, InstanceID: "deleted-instance"}).Error)
	const base = "/api/request_plugin/moderation"
	const one = base + "/risk_hashes/by_fingerprint"
	const all = base + "/risk_hashes/all"
	const yes = `{"confirm":true}`
	router := gin.New()
	router.GET(base+"/status", middleware.RootAuth(), ContentModerationStatus)
	router.GET(base+"/audits", middleware.RootAuth(), ListContentModerationAudits)
	router.DELETE(one, middleware.RootAuth(), DeleteModerationRiskFingerprint)
	router.DELETE(all, middleware.RootAuth(), ClearAllModerationRiskHashes)
	call := func(method, path, token, body, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		if proof != "" {
			request.Header.Set("X-Security-Proof", proof)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	status := call(http.MethodGet, base+"/status", browser.AccessToken, "", "")
	require.Equal(t, http.StatusOK, status.Code)
	assert.EqualValues(t, 2, gjson.Get(status.Body.String(), "data.flagged_hash_count").Int())
	assert.NotContains(t, status.Body.String(), fingerprint)
	listed := call(http.MethodGet, base+"/audits", browser.AccessToken, "", "")
	require.Equal(t, http.StatusOK, listed.Code)
	assert.Equal(t, "no-store", listed.Header().Get("Cache-Control"))
	assert.Equal(t, fingerprint, gjson.Get(listed.Body.String(), "data.items.0.risk_fingerprint").Str)
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, base+"/audits", pat, "", "").Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, base+"/status", pat, "", "").Code)
	assert.Equal(t, http.StatusUnauthorized, call(http.MethodDelete, all, "", yes, "").Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodDelete, all, pat, yes, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodDelete, one, browser.AccessToken, `{"fingerprint":"invalid"}`, "").Code)
	body := fmt.Sprintf(`{"fingerprint":%q}`, " "+strings.ToUpper(fingerprint)+" ")
	assert.Equal(t, http.StatusForbidden, call(http.MethodDelete, one, pat, body, "").Code)
	removed := call(http.MethodDelete, one, browser.AccessToken, body, "")
	require.Equal(t, http.StatusOK, removed.Code, removed.Body.String())
	assert.EqualValues(t, 1, gjson.Get(removed.Body.String(), "data.removed_hashes").Int())
	assert.NotContains(t, removed.Body.String(), fingerprint)
	assert.Equal(t, http.StatusForbidden, call(http.MethodDelete, all, browser.AccessToken, yes, "").Code)
	operation := service.VerificationOperation{Scope: service.VerificationScopeModerationRiskHashesClear}
	proof := issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodDelete, all, browser.AccessToken, `{"confirm":false}`, proof).Code)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodDelete, all, browser.AccessToken, `{"confirm":true,"instance_id":"fixture-instance"}`, proof).Code)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodDelete, all+"?instance_id=fixture-instance", browser.AccessToken, yes, proof).Code)
	assert.Equal(t, http.StatusForbidden, call(http.MethodDelete, all, other.AccessToken, yes, proof).Code)
	wrongScope := service.VerificationOperation{Scope: service.VerificationScopePromptAuditInput, Context: []byte(fmt.Sprintf(`{"audit_id":%d}`, event.ID))}
	wrongProof := issueSecurityEnrollmentProof(t, identity, wrongScope, service.VerificationMethodTwoFA)
	denied := call(http.MethodDelete, all, browser.AccessToken, yes, wrongProof)
	assert.Equal(t, "SECURITY_PROOF_SCOPE_MISMATCH", gjson.Get(denied.Body.String(), "code").Str)
	cleared := call(http.MethodDelete, all, browser.AccessToken, yes, proof)
	require.Equal(t, http.StatusOK, cleared.Code, cleared.Body.String())
	assert.EqualValues(t, 1, gjson.Get(cleared.Body.String(), "data.removed_hashes").Int())
	replayed := call(http.MethodDelete, all, browser.AccessToken, yes, proof)
	assert.Equal(t, "SECURITY_PROOF_CONSUMED", gjson.Get(replayed.Body.String(), "code").Str)
	expiring := issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	require.NoError(t, model.DB.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	expired := call(http.MethodDelete, all, browser.AccessToken, yes, expiring)
	assert.Equal(t, http.StatusForbidden, expired.Code)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(expired.Body.String(), "code").Str)
	status = call(http.MethodGet, base+"/status", browser.AccessToken, "", "")
	assert.Equal(t, "0", gjson.Get(status.Body.String(), "data.flagged_hash_count").Raw)
	var saved model.ContentModerationAudit
	require.NoError(t, model.DB.First(&saved, event.ID).Error)
	assert.Equal(t, event.InputExcerpt, saved.InputExcerpt)
	assert.Equal(t, event.Decision, saved.Decision)
	assert.Empty(t, saved.RiskHash)
	var audits []model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action IN ?", []string{"request_plugin.risk_hashes_cleared", "request_plugin.risk_hash_removed"}).Find(&audits).Error)
	require.NotEmpty(t, audits)
	encoded, err := common.Marshal(audits)
	require.NoError(t, err)
	for _, secret := range []string{fingerprint, orphan, proof} {
		assert.NotContains(t, string(encoded), secret)
	}
}

func enableModerationRiskControlFixture(t *testing.T) {
	t.Helper()
	require.NoError(t, model.DB.AutoMigrate(&model.Option{}, &model.SystemTask{}))
	previous := model.ActiveModerationRiskControl().Err() == nil
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	_, err = model.SaveModerationRiskControl(t.Context(), version, true)
	require.NoError(t, err)
	if !previous {
		t.Cleanup(func() {
			ctx := context.Background()
			active, err := model.ReadRequestPluginConfigVersion(ctx)
			require.NoError(t, err)
			_, err = model.SaveModerationRiskControl(ctx, active, false)
			require.NoError(t, err)
		})
	}
}

func TestModerationAllowlistSaveBindsRootSessionRevisionAndUserIDs(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	enableModerationRiskControlFixture(t)
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "allowlist-fixture")
	require.NoError(t, err)
	other, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "other-allowlist-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(browser.AccessToken)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	require.NoError(t, model.DB.Create(&model.User{Id: 12, Username: "review-fixture", Email: "review@example.test", AffCode: "acl12"}).Error)
	const path = "/api/request_plugin/moderation/allowlist"
	routes := gin.New()
	routes.GET(path, middleware.RootAuth(), ListModerationAllowlist)
	routes.PUT(path, middleware.RootAuth(), UpdateModerationAllowlist)
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		current, err := model.ReadRequestPluginConfigVersion(context.Background())
		require.NoError(t, err)
		_, err = model.SaveModerationLogOnlyUsers(context.Background(), current, []int{})
		require.NoError(t, err)
	})
	requestBody := func(revision int64, ids string) string {
		return fmt.Sprintf(`{"expected_config_version":%d,"risk_control_log_only_user_ids":%s}`, revision, ids)
	}
	call := func(token, body, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	body := requestBody(version, `[32,12,32]`)
	assert.Equal(t, http.StatusForbidden, call(pat, body, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(browser.AccessToken, requestBody(version, `[12,0]`), "").Code)
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(call(browser.AccessToken, body, "").Body.String(), "code").Str)
	operation := service.VerificationOperation{Scope: service.VerificationScopeModerationAllowlist, Context: []byte(body)}
	proof := issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	wrong := call(browser.AccessToken, requestBody(version, `[12,33]`), proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(wrong.Body.String(), "code").Str)
	assert.Equal(t, http.StatusForbidden, call(other.AccessToken, body, proof).Code)
	assert.Equal(t, http.StatusConflict, call(browser.AccessToken, requestBody(version+1, `[12,32]`), proof).Code)
	saved := call(browser.AccessToken, requestBody(version, `[12,32]`), proof)
	require.Equal(t, http.StatusOK, saved.Code, saved.Body.String())
	assert.Equal(t, `[12,32]`, gjson.Get(saved.Body.String(), "data.risk_control_log_only_user_ids").Raw)
	require.True(t, model.ModerationLogOnlyUser(12))
	assert.False(t, model.ModerationLogOnlyUser(33))
	list := func(token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	assert.Equal(t, http.StatusForbidden, list(pat).Code)
	listed := list(browser.AccessToken)
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	assert.Equal(t, "no-store", listed.Header().Get("Cache-Control"))
	assert.JSONEq(t, `[{"id":12,"username":"review-fixture","email":"review@example.test"}]`, gjson.Get(listed.Body.String(), "data.users").Raw)
	assert.Equal(t, `[12,32]`, gjson.Get(listed.Body.String(), "data.risk_control_log_only_user_ids").Raw, "IDs without a current user remain removable")
	assert.Equal(t, http.StatusConflict, call(browser.AccessToken, body, proof).Code)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(call(browser.AccessToken, requestBody(version+1, `[12,32]`), proof).Body.String(), "code").Str)

	clear := requestBody(version+1, `[]`)
	clearProof := issueSecurityEnrollmentProof(t, identity, service.VerificationOperation{Scope: service.VerificationScopeModerationAllowlist, Context: []byte(clear)}, service.VerificationMethodTwoFA)
	require.NoError(t, model.DB.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(call(browser.AccessToken, clear, clearProof).Body.String(), "code").Str)
	assert.True(t, model.ModerationLogOnlyUser(12), "a failed verification does not modify the saved allowlist")
}

func TestModerationUserReleaseRequiresCurrentSuspensionAndRootProofWithoutAuditRow(t *testing.T) {
	root, _, target := setupAdminUserTest(t)
	database := model.DB
	require.NoError(t, database.AutoMigrate(&model.ContentModerationAuditDetail{}, &model.ContentModerationIncident{}))
	operator, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "moderation-release-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(operator.AccessToken)
	require.NoError(t, err)
	otherBrowser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "other-moderation-release-fixture")
	require.NoError(t, err)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "user:write")
	require.NoError(t, database.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	oldTargetSession, err := service.CreateLoginSession(target.Id, "password", "127.0.0.1", "target-release-fixture")
	require.NoError(t, err)
	oldTargetIdentity, err := service.ParseAccessToken(oldTargetSession.AccessToken)
	require.NoError(t, err)
	manual := model.User{Username: "moderation-manual", Role: common.RoleCommonUser, Status: common.UserStatusDisabled, AuthVersion: 3, AffCode: "mrl-manual"}
	require.NoError(t, database.Create(&manual).Error)
	admin := model.User{Username: "moderation-operator", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "mrl-admin"}
	require.NoError(t, database.Create(&admin).Error)
	adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "non-root-release-fixture")
	require.NoError(t, err)
	adminIdentity, err := service.ParseAccessToken(adminSession.AccessToken)
	require.NoError(t, err)
	_, err = service.GetVerificationRequirements(adminIdentity, service.VerificationScopeModerationSuspension)
	require.ErrorIs(t, err, service.ErrVerificationForbidden)

	now := time.Now().Unix()
	event := model.ContentModerationAudit{EventKey: "release-fixture", RequestID: "refused-request", UserID: target.Id,
		InstanceID: "release-fixture", Engine: "openai", Stage: "ingress", Mode: "enforce", Category: "violence", Decision: model.ModerationAuditBlock,
		CreatedAt: now, ExpiresAt: now + 86400}
	require.NoError(t, model.StoreContentModerationAudit(t.Context(), &event))
	actions, err := model.ApplyContentModerationIncident(t.Context(), &event, model.ModerationIncidentPolicy{BanHits: 1})
	require.NoError(t, err)
	require.True(t, actions.Disabled)
	require.NoError(t, database.Delete(&event).Error, "simulate a restored suspension without its diagnostic audit row")
	require.NoError(t, database.Create(&model.ContentModerationSuspension{UserID: manual.Id, AuditID: event.ID, AuthVersion: manual.AuthVersion - 1}).Error)

	const base = "/api/request_plugin/moderation/users"
	routes := gin.New()
	routes.GET(base+"/:id/suspension", middleware.RootAuth(), GetContentModerationUserSuspension)
	routes.POST(base+"/:id/unban", middleware.RootAuth(), ReleaseContentModerationUserSuspension)
	call := func(method, path, bearer, body, proof string, status int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		require.Equal(t, status, response.Code, response.Body.String())
		return response
	}
	viewPath := fmt.Sprintf("%s/%d/suspension", base, target.Id)
	writePath := fmt.Sprintf("%s/%d/unban", base, target.Id)
	manualWritePath := fmt.Sprintf("%s/%d/unban", base, manual.Id)
	requestBody := fmt.Sprintf(`{"audit_id":%d}`, event.ID)
	for _, denied := range []struct {
		token  string
		status int
	}{{"", http.StatusUnauthorized}, {pat, http.StatusForbidden}, {adminSession.AccessToken, http.StatusForbidden}} {
		call(http.MethodGet, viewPath, denied.token, "", "", denied.status)
		call(http.MethodPost, writePath, denied.token, requestBody, "", denied.status)
	}
	listed := call(http.MethodGet, viewPath, operator.AccessToken, "", "", http.StatusOK)
	assert.Equal(t, "no-store", listed.Header().Get("Cache-Control"))
	assert.JSONEq(t, requestBody, gjson.Get(listed.Body.String(), "data").Raw)
	manualStatus := call(http.MethodGet, fmt.Sprintf("%s/%d/suspension", base, manual.Id), operator.AccessToken, "", "", http.StatusOK)
	assert.Equal(t, "null", gjson.Get(manualStatus.Body.String(), "data").Raw)
	call(http.MethodPost, writePath, operator.AccessToken, `{"audit_id":0}`, "", http.StatusBadRequest)
	missing := call(http.MethodPost, writePath, operator.AccessToken, requestBody, "", http.StatusForbidden)
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(missing.Body.String(), "code").Str)
	issue := func(userID, auditID int) string {
		t.Helper()
		operation := service.VerificationOperation{Scope: service.VerificationScopeModerationSuspension,
			Context: []byte(fmt.Sprintf(`{"user_id":%d,"audit_id":%d}`, userID, auditID))}
		return issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	}
	expired := issue(target.Id, event.ID)
	require.NoError(t, database.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	expiredResult := call(http.MethodPost, writePath, operator.AccessToken, requestBody, expired, http.StatusForbidden)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(expiredResult.Body.String(), "code").Str)
	manualProof := issue(manual.Id, event.ID)
	call(http.MethodPost, manualWritePath, operator.AccessToken, requestBody, manualProof, http.StatusConflict)
	stale := issue(target.Id, event.ID+1)
	call(http.MethodPost, writePath, operator.AccessToken, fmt.Sprintf(`{"audit_id":%d}`, event.ID+1), stale, http.StatusConflict)
	ordinaryEnable := issueSecurityEnrollmentProof(t, identity, service.VerificationOperation{Scope: service.VerificationScopeAdminUserManage,
		Context: []byte(fmt.Sprintf(`{"user_id":%d,"action":"enable"}`, target.Id))}, service.VerificationMethodTwoFA)
	wrongScope := call(http.MethodPost, writePath, operator.AccessToken, requestBody, ordinaryEnable, http.StatusForbidden)
	assert.Equal(t, "SECURITY_PROOF_SCOPE_MISMATCH", gjson.Get(wrongScope.Body.String(), "code").Str)
	proof := issue(target.Id, event.ID)
	call(http.MethodPost, writePath, otherBrowser.AccessToken, requestBody, proof, http.StatusForbidden)
	for _, mismatch := range []struct{ path, body string }{
		{manualWritePath, requestBody},
		{writePath, fmt.Sprintf(`{"audit_id":%d}`, event.ID+1)},
	} {
		response := call(http.MethodPost, mismatch.path, operator.AccessToken, mismatch.body, proof, http.StatusForbidden)
		assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(response.Body.String(), "code").Str)
	}
	var stored model.User
	require.NoError(t, database.First(&stored, target.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, stored.Status)
	assert.Equal(t, oldTargetIdentity.UserAuthVersion+1, stored.AuthVersion)
	saved := call(http.MethodPost, writePath, operator.AccessToken, requestBody, proof, http.StatusOK)
	assert.True(t, gjson.Get(saved.Body.String(), "success").Bool())
	replay := call(http.MethodPost, writePath, operator.AccessToken, requestBody, proof, http.StatusForbidden)
	assert.Equal(t, "SECURITY_PROOF_CONSUMED", gjson.Get(replay.Body.String(), "code").Str)
	require.NoError(t, database.First(&stored, target.Id).Error)
	assert.Equal(t, common.UserStatusEnabled, stored.Status)
	assert.Equal(t, oldTargetIdentity.UserAuthVersion+2, stored.AuthVersion)
	_, _, err = service.ValidateLoginSession(oldTargetIdentity)
	assert.Error(t, err, "the old dashboard session must not regain access")
	require.NoError(t, database.First(&manual, manual.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, manual.Status)
	var suspension model.ContentModerationSuspension
	require.NoError(t, database.Where("user_id = ?", target.Id).Take(&suspension).Error)
	assert.Zero(t, suspension.AuthVersion)
	assert.Positive(t, suspension.ClearedAt)
	var audit model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND success = ?", "user.manage", true).Take(&audit).Error)
	encoded, err := common.Marshal(audit)
	require.NoError(t, err)
	assert.Contains(t, string(encoded), fmt.Sprintf(`"moderation_audit_id":%d`, event.ID))
	assert.NotContains(t, string(encoded), proof)
}

func TestCyberSessionPolicyRequiresRootProofBoundToSettings(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "cyber-session-policy-test")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(browser.AccessToken)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	const path = "/api/request_plugin/moderation/cyber-session"
	routes := gin.New()
	routes.GET(path, middleware.RootAuth(), GetCyberSessionPolicy)
	routes.PUT(path, middleware.RootAuth(), UpdateCyberSessionPolicy)
	call := func(method, token, body, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	previous, wasConfigured := model.ActiveCyberSessionPolicy()
	previousOptions := common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() {
		ctx := context.Background()
		if wasConfigured {
			version, err := model.ReadRequestPluginConfigVersion(ctx)
			require.NoError(t, err)
			_, err = model.SaveCyberSessionPolicy(ctx, version, previous)
			require.NoError(t, err)
		} else {
			require.NoError(t, model.DB.Where(&model.Option{Key: model.ModerationCyberSessionOption}).Delete(&model.Option{}).Error)
			require.NoError(t, model.LoadOptionsFromDatabase())
		}
		common.OptionMap = previousOptions
	})
	response := call(http.MethodGet, browser.AccessToken, "", "")
	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.Equal(t, "false", gjson.Get(response.Body.String(), "data.enabled").Raw)
	assert.EqualValues(t, 3600, gjson.Get(response.Body.String(), "data.ttl_seconds").Int())
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, pat, "", "").Code)
	const draft = `{"expected_config_version":1,"enabled":true,"ttl_seconds":90}`
	assert.Equal(t, http.StatusForbidden, call(http.MethodPut, pat, draft, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(http.MethodPut, browser.AccessToken, strings.Replace(draft, ":90", ":0", 1), "").Code)
	response = call(http.MethodPut, browser.AccessToken, draft, "")
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(response.Body.String(), "code").Str)
	proof := issueSecurityEnrollmentProof(t, identity, service.VerificationOperation{Scope: service.VerificationScopeCyberSessionPolicy, Context: []byte(draft)}, service.VerificationMethodTwoFA)
	different := strings.Replace(draft, ":90", ":91", 1)
	response = call(http.MethodPut, browser.AccessToken, different, proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(response.Body.String(), "code").Str)
	response = call(http.MethodPut, browser.AccessToken, draft, proof)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.EqualValues(t, 2, gjson.Get(response.Body.String(), "data.config_version").Int())
	assert.Equal(t, http.StatusConflict, call(http.MethodPut, browser.AccessToken, draft, proof).Code)
	const disable = `{"expected_config_version":2,"enabled":false,"ttl_seconds":90}`
	expiring := issueSecurityEnrollmentProof(t, identity, service.VerificationOperation{Scope: service.VerificationScopeCyberSessionPolicy, Context: []byte(disable)}, service.VerificationMethodTwoFA)
	require.NoError(t, model.DB.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	response = call(http.MethodPut, browser.AccessToken, disable, expiring)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(response.Body.String(), "code").Str)
	settings, configured := model.ActiveCyberSessionPolicy()
	assert.True(t, configured)
	assert.Equal(t, model.CyberSessionPolicy{Enabled: true, TTLSeconds: 90}, settings)
	assert.False(t, model.ActiveRequestPluginConfigRevision().RiskControlEnabled)
}

func TestModerationProviderKeysAreWriteOnlyAndManagedPerEngine(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "moderation-provider-keys-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(browser.AccessToken)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk, previousOptions := model.ActiveModerationRiskControl().Err() == nil, common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() {
		ctx := context.Background()
		current, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, current, previousRisk)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousInstances)}))
		common.OptionMap = previousOptions
	})
	const instanceID = "moderation-provider-keys-fixture"
	const primary, removed, appended, typesafe, replacement = "fixture-openai-keep-one", "fixture-openai-remove", "fixture-openai-appended", "fixture-typesafe-original", "fixture-typesafe-replacement"
	observed := make(chan string, 10)
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		observed <- request.Header.Get("Authorization")
		if request.URL.Path == "/v1/systemone" {
			var payload struct{ Questions map[string]common.RawMessage }
			assert.NoError(t, common.DecodeJson(request.Body, &payload))
			answers := make(map[string]map[string]any, len(payload.Questions))
			for category := range payload.Questions {
				answers[category] = map[string]any{"type": "noul", "noul": 0.2}
			}
			data, err := common.Marshal(map[string]any{"model": "fixture-jev", "answers": answers})
			assert.NoError(t, err)
			_, _ = writer.Write(data)
			return
		}
		_, _ = io.WriteString(writer, `{"results":[{"category_scores":{"violence":0.1}}]}`)
	}))
	t.Cleanup(provider.Close)
	plugin, ok := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, ok)
	initial, err := plugin.ValidateConfig([]byte(fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q,"apiKeys":[{"key":%q}],"typeSafeUrl":%q,"typeSafeApiKey":%q,"auditAutoBanEnabled":false,"auditSampleRate":17}`, provider.URL, primary, removed, provider.URL+"/v1/systemone", typesafe)))
	require.NoError(t, err)
	stored, err := common.Marshal([]request_plugin_setting.Instance{{ID: instanceID, Name: "Fixture", Plugin: "content-moderation", Config: initial}})
	require.NoError(t, err)
	version, err := model.SaveRequestPluginConfig(t.Context(), 1, string(stored))
	require.NoError(t, err)
	const keysPath = "/api/request_plugin/moderation/keys"
	const settingsPath = "/api/request_plugin/instances"
	routes := gin.New()
	routes.GET(keysPath, middleware.RootAuth(), GetModerationProviderKeys)
	routes.PUT(keysPath, middleware.RootAuth(), UpdateModerationProviderKeys)
	routes.GET(settingsPath, middleware.RootAuth(), GetRequestPluginInstances)
	routes.PUT(settingsPath, middleware.RootAuth(), UpdateRequestPluginInstances)
	routes.POST(keysPath+"/probe", middleware.RootAuth(), ProbeContentModerationKeys)
	call := func(method, path, credential, body, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+credential)
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	require.Equal(t, http.StatusForbidden, call(http.MethodGet, keysPath+"?instance_id="+instanceID, pat, "", "").Code)
	listed := call(http.MethodGet, keysPath+"?instance_id="+instanceID, browser.AccessToken, "", "")
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	assert.Equal(t, "no-store", listed.Header().Get("Cache-Control"))
	deleteHash := gjson.Get(listed.Body.String(), "data.engines.openai.keys.1.fingerprint").Str
	require.Len(t, deleteHash, 64)
	beforeTypeSafe := gjson.Get(listed.Body.String(), "data.engines.typesafe.keys.0.fingerprint").Str
	require.Len(t, beforeTypeSafe, 64)
	wire := func(update service.ModerationProviderKeyUpdate) string {
		value, err := common.Marshal(update)
		require.NoError(t, err)
		return string(value)
	}
	issue := func(update service.ModerationProviderKeyUpdate) string {
		operation, err := update.Verification()
		require.NoError(t, err)
		return issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	}
	appendKeys := service.ModerationProviderKeyUpdate{ExpectedVersion: version, InstanceID: instanceID, Engine: "openai",
		Keys: []string{primary, " " + appended, appended}, DeleteHashes: []string{deleteHash}}
	withoutProof := call(http.MethodPut, keysPath, browser.AccessToken, wire(appendKeys), "")
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(withoutProof.Body.String(), "code").Str)
	assert.Equal(t, http.StatusForbidden, call(http.MethodPut, keysPath, pat, wire(appendKeys), "").Code)
	proof := issue(appendKeys)
	changed := appendKeys
	changed.Keys = []string{replacement}
	wrong := call(http.MethodPut, keysPath, browser.AccessToken, wire(changed), proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(wrong.Body.String(), "code").Str)
	changed = appendKeys
	changed.DeleteHashes = []string{beforeTypeSafe}
	invalidSelectionProof := issue(changed)
	assert.Equal(t, http.StatusConflict, call(http.MethodPut, keysPath, browser.AccessToken, wire(changed), invalidSelectionProof).Code)
	replay := call(http.MethodPut, keysPath, browser.AccessToken, wire(changed), invalidSelectionProof)
	assert.Equal(t, "SECURITY_PROOF_CONSUMED", gjson.Get(replay.Body.String(), "code").Str)
	updated := call(http.MethodPut, keysPath, browser.AccessToken, wire(appendKeys), proof)
	require.Equal(t, http.StatusOK, updated.Code, updated.Body.String())
	assert.EqualValues(t, 2, gjson.Get(updated.Body.String(), "data.engines.openai.keys.#").Int())
	assert.Equal(t, beforeTypeSafe, gjson.Get(updated.Body.String(), "data.engines.typesafe.keys.0.fingerprint").Str)
	assert.NotContains(t, updated.Body.String(), deleteHash)
	assert.Equal(t, http.StatusConflict, call(http.MethodPut, keysPath, browser.AccessToken, wire(appendKeys), proof).Code)
	version = gjson.Get(updated.Body.String(), "data.config_version").Int()
	probe := func(revision int64, engine string) *httptest.ResponseRecorder {
		const scopeBody = `{"instance_id":%q,"expected_config_version":%d,"expected_node":%q,"engine":%q}`
		return call(http.MethodPost, keysPath+"/probe", browser.AccessToken, fmt.Sprintf(scopeBody, instanceID, revision, common.NodeName, engine), "")
	}
	probed := probe(version, "openai")
	require.Equal(t, http.StatusOK, probed.Code, probed.Body.String())
	require.Len(t, observed, 2)
	assert.ElementsMatch(t, []string{"Bearer " + primary, "Bearer " + appended}, []string{<-observed, <-observed})
	read := call(http.MethodGet, settingsPath, browser.AccessToken, "", "")
	require.Equal(t, http.StatusOK, read.Code)
	instances := gjson.Get(read.Body.String(), "data.instances").Raw
	ordinary := call(http.MethodPut, settingsPath, browser.AccessToken, fmt.Sprintf(`{"expected_config_version":%d,"instances":%s}`, version, instances), "")
	require.Equal(t, http.StatusOK, ordinary.Code, ordinary.Body.String())
	version = gjson.Get(ordinary.Body.String(), "data.config_version").Int()
	changedEndpoint := strings.Replace(instances, provider.URL, "https://different.invalid", 1)
	denied := call(http.MethodPut, settingsPath, browser.AccessToken, fmt.Sprintf(`{"expected_config_version":%d,"instances":%s}`, version, changedEndpoint), "")
	assert.Equal(t, http.StatusBadRequest, denied.Code)
	assert.Contains(t, denied.Body.String(), "Clear saved moderation keys before changing their destination")
	replace := service.ModerationProviderKeyUpdate{ExpectedVersion: version, InstanceID: instanceID, Engine: "typesafe", Mode: "replace", Keys: []string{replacement}}
	expiring := issue(replace)
	require.NoError(t, model.DB.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	expired := call(http.MethodPut, keysPath, browser.AccessToken, wire(replace), expiring)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(expired.Body.String(), "code").Str)
	replaced := call(http.MethodPut, keysPath, browser.AccessToken, wire(replace), issue(replace))
	require.Equal(t, http.StatusOK, replaced.Code, replaced.Body.String())
	assert.NotEqual(t, beforeTypeSafe, gjson.Get(replaced.Body.String(), "data.engines.typesafe.keys.0.fingerprint").Str)
	assert.Equal(t, gjson.Get(updated.Body.String(), "data.engines.openai.keys").Raw, gjson.Get(replaced.Body.String(), "data.engines.openai.keys").Raw)
	version = gjson.Get(replaced.Body.String(), "data.config_version").Int()
	typeSafeProbe := probe(version, "typesafe")
	require.Equal(t, http.StatusOK, typeSafeProbe.Code, typeSafeProbe.Body.String())
	assert.Equal(t, "ok", gjson.Get(typeSafeProbe.Body.String(), "data.keys.0.result").Str)
	require.Len(t, observed, 1)
	assert.Equal(t, "Bearer "+replacement, <-observed)
	var sealed model.Option
	require.NoError(t, model.DB.Where(&model.Option{Key: request_plugin_setting.InstancesOption}).Take(&sealed).Error)
	for _, secret := range []string{primary, removed, appended, typesafe, replacement, proof} {
		assert.NotContains(t, sealed.Value, secret)
		for _, response := range []*httptest.ResponseRecorder{listed, updated, read, ordinary, replaced, probed} {
			assert.NotContains(t, response.Body.String(), secret)
			assert.NotContains(t, response.Body.String(), "moderationProviderKeyBoxes")
		}
	}
	clear := service.ModerationProviderKeyUpdate{ExpectedVersion: version, InstanceID: instanceID, Engine: "typesafe", Mode: "clear"}
	cleared := call(http.MethodPut, keysPath, browser.AccessToken, wire(clear), issue(clear))
	require.Equal(t, http.StatusOK, cleared.Code, cleared.Body.String())
	assert.Equal(t, `[]`, gjson.Get(cleared.Body.String(), "data.engines.typesafe.keys").Raw)
	assert.EqualValues(t, 2, gjson.Get(cleared.Body.String(), "data.engines.openai.keys.#").Int())
	afterClear := probe(gjson.Get(cleared.Body.String(), "data.config_version").Int(), "typesafe")
	require.Equal(t, http.StatusOK, afterClear.Code, afterClear.Body.String())
	assert.Equal(t, `[]`, gjson.Get(afterClear.Body.String(), "data.keys").Raw)
	assert.Empty(t, observed, "clearing saved credentials does not send an anonymous request to the override")
	var operations []model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND success = ?", "request_plugin.moderation_provider_keys_updated", true).Find(&operations).Error)
	require.Len(t, operations, 3)
	logs, err := common.Marshal(operations)
	require.NoError(t, err)
	for _, secret := range []string{primary, removed, appended, typesafe, replacement, proof, invalidSelectionProof, deleteHash} {
		assert.NotContains(t, string(logs), secret)
	}
}

func TestCentralModerationMailTemplatesPreviewSaveDeliverAndRestore(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{},
		&model.ContentModerationIncident{}, &model.ContentModerationSuspension{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	session, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "moderation-mail-template-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(session.AccessToken)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk := model.ActiveModerationRiskControl().Err() == nil
	previousOptions := common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() {
		ctx := context.Background()
		version, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		version, err = model.SaveModerationMailTemplates(ctx, version, model.ModerationMailCatalog{})
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousInstances)}))
		common.OptionMap = previousOptions
	})
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	version, err = model.SaveRequestPluginConfig(t.Context(), version, `[{"id":"rp_mail_private","plugin":"content-moderation","name":"Private audit","global":true,"enabled":false,"config":{"auditStoreExcerpt":false,"auditCyberPolicyEmail":true,"auditAutoBanEnabled":false}}]`)
	require.NoError(t, err)
	mailbox := newSecurityMailbox(t)
	t.Cleanup(func() {
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()
			return status["notifications"].Active+status["notifications"].Pending+status["records"].Active+status["records"].Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
	})
	const email, recipient, requestID = "reviewer@example.test", "Reviewer & Co", "moderation-mail-delivery-fixture"
	user := model.User{Username: "moderation-mail-reviewer", DisplayName: recipient, Email: email, Group: "default", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, AffCode: "mmt1", Setting: `{"language":"zhTW"}`}
	require.NoError(t, model.DB.Create(&user).Error)
	const path = "/api/request_plugin/moderation/mail-template"
	router := gin.New()
	router.GET(path, middleware.RootAuth(), GetModerationMailTemplate)
	router.PUT(path, middleware.RootAuth(), UpdateModerationMailTemplate)
	router.POST(path+"/preview", middleware.RootAuth(), PreviewModerationMailTemplate)
	call := func(method, address, token string, body any, proof string) *httptest.ResponseRecorder {
		payload, err := common.Marshal(body)
		require.NoError(t, err)
		request := httptest.NewRequest(method, address, bytes.NewReader(payload))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-Security-Proof", proof)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	const event, locale = model.ModerationMailCyber, "zh-TW"
	get := path + "?event=" + event + "&locale=" + locale
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, get, pat, nil, "").Code)
	defaultValue := call(http.MethodGet, get, session.AccessToken, nil, "")
	require.Equal(t, http.StatusOK, defaultValue.Code, defaultValue.Body.String())
	assert.Equal(t, "no-store", defaultValue.Header().Get("Cache-Control"))
	assert.False(t, gjson.Get(defaultValue.Body.String(), "data.is_custom").Bool())
	const upstreamMessage = "Upstream <fixture> refused. token=fixture-private-value"
	const redactedMessage = "Upstream <fixture> refused. [redacted]"
	template := model.ModerationMailTemplate{Subject: "Central {{ request_id }}", HTML: `<div><p>Hi <strong>{{recipient_name}}</strong>.</p><p>{{model}}</p><p>{{upstream_message}}</p><a href="https://help.example.test">Help</a></div>`}
	previewRequest := map[string]any{"event": event, "locale": locale, "template": template,
		"variables": map[string]string{"recipient_name": recipient, "request_id": requestID, "model": "<fixture-model>", "upstream_message": redactedMessage}}
	preview := call(http.MethodPost, path+"/preview", session.AccessToken, previewRequest, "")
	require.Equal(t, http.StatusOK, preview.Code, preview.Body.String())
	assert.Equal(t, "Central "+requestID, gjson.Get(preview.Body.String(), "data.subject").Str)
	previewHTML := gjson.Get(preview.Body.String(), "data.html").Str
	assert.Contains(t, previewHTML, "<strong>Reviewer &amp; Co</strong>")
	assert.Contains(t, previewHTML, "&lt;fixture-model&gt;")
	assert.Contains(t, previewHTML, "Upstream &lt;fixture&gt; refused. [redacted]")
	for _, unsafe := range []string{`<p>{{password}}</p>`, `<img src="https://help.example.test/test">`, `<p style="background-image:u&#114;l(https://help.example.test/test)">x</p>`,
		`<a href="javascript:example">bad link</a>`, `<a href="https://help.example.test/{{request_id}}">bad variable context</a>`, `<p><b>unclosed</p>`} {
		response := call(http.MethodPost, path+"/preview", session.AccessToken, map[string]any{
			"event": event, "locale": locale, "template": model.ModerationMailTemplate{Subject: "Fixture", HTML: unsafe}}, "")
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	}
	current, err := model.ReadRequestPluginConfigSnapshot(t.Context())
	require.NoError(t, err)
	assert.Equal(t, version, current.Version, "preview performs no writes")
	assert.Empty(t, current.MailTemplates)
	mailbox.mutex.Lock()
	assert.Empty(t, mailbox.mail)
	mailbox.mutex.Unlock()
	update := service.ModerationMailTemplateUpdate{ExpectedVersion: version, Event: event, Locale: locale, Template: &template}
	assert.Equal(t, http.StatusForbidden, call(http.MethodPut, path, pat, update, "").Code)
	denied := call(http.MethodPut, path, session.AccessToken, update, "")
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(denied.Body.String(), "code").Str)
	op, err := update.Verification()
	require.NoError(t, err)
	proof := issueSecurityEnrollmentProof(t, identity, op, service.VerificationMethodTwoFA)
	wrong := update
	wrong.Locale = "en"
	denied = call(http.MethodPut, path, session.AccessToken, wrong, proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(denied.Body.String(), "code").Str)
	wrong = update
	wrong.Template = &model.ModerationMailTemplate{Subject: "Different", HTML: template.HTML}
	denied = call(http.MethodPut, path, session.AccessToken, wrong, proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(denied.Body.String(), "code").Str)
	saved := call(http.MethodPut, path, session.AccessToken, update, proof)
	require.Equal(t, http.StatusOK, saved.Code, saved.Body.String())
	assert.True(t, gjson.Get(saved.Body.String(), "data.is_custom").Bool())
	assert.Equal(t, http.StatusConflict, call(http.MethodPut, path, session.AccessToken, update, proof).Code)
	require.NoError(t, model.LoadOptionsFromDatabase())
	assert.False(t, gjson.Get(call(http.MethodGet, path+"?event="+event+"&locale=en", session.AccessToken, nil, "").Body.String(), "data.is_custom").Bool())
	refusal := service.ParseUpstreamCyberPolicy([]byte(fmt.Sprintf(`{"error":{"code":"cyber_policy"},"response":{"error":{"message":%q}},"request":"private reflected input"}`, upstreamMessage)), http.StatusForbidden)
	require.NotNil(t, refusal)
	deliver := func(id string) {
		ctx := context.WithValue(t.Context(), common.RequestIdKey, id)
		service.RecordUpstreamCyberPolicyAudits(ctx, service.ModerationAuditRequest{UserID: user.Id, Model: "<fixture-model>", Group: "default", Endpoint: "/v1/responses"}, nil, http.StatusForbidden, refusal)
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: id, Limit: 1})
			if assert.NoError(check, err) && assert.Len(check, rows, 1) {
				assert.Equal(check, "accepted", rows[0].HitEmail)
				assert.False(check, rows[0].AutoDisabled)
				assert.Empty(check, rows[0].InputExcerpt)
				assert.Empty(check, rows[0].UpstreamEvidence)
			}
		}, 5*time.Second, 10*time.Millisecond)
	}
	deliver(requestID)
	mailbox.mutex.Lock()
	messages := slices.Clone(mailbox.mail[email])
	mailbox.mutex.Unlock()
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0], "Subject: =?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte("Central "+requestID))+"?=")
	assert.Contains(t, messages[0], previewHTML, "the preview and actual delivery use the same HTML renderer")
	reset := service.ModerationMailTemplateUpdate{ExpectedVersion: gjson.Get(saved.Body.String(), "data.config_version").Int(), Event: event, Locale: locale}
	operation, err := reset.Verification()
	require.NoError(t, err)
	restored := call(http.MethodPut, path, session.AccessToken, reset, issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA))
	require.Equal(t, http.StatusOK, restored.Code, restored.Body.String())
	assert.False(t, gjson.Get(restored.Body.String(), "data.is_custom").Bool())
	assert.Equal(t, gjson.Get(defaultValue.Body.String(), "data.template").Raw, gjson.Get(restored.Body.String(), "data.template").Raw)
	assert.Contains(t, gjson.Get(restored.Body.String(), "data.template.html").Str, "{{upstream_message}}")
	defaultID := requestID + "-default"
	deliver(defaultID)
	mailbox.mutex.Lock()
	messages = slices.Clone(mailbox.mail[email])
	mailbox.mutex.Unlock()
	require.Len(t, messages, 2)
	assert.Contains(t, messages[1], "上游說明：Upstream &lt;fixture&gt; refused. [redacted]")
	assert.Contains(t, messages[1], "模型：&lt;fixture-model&gt;")
	assert.Contains(t, messages[1], defaultID)
	assert.NotContains(t, strings.Join(messages, "\n"), "fixture-private-value")
	assert.NotContains(t, strings.Join(messages, "\n"), "private reflected input")
	var actions []model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND success = ?", "request_plugin.moderation_mail_template_updated", true).Find(&actions).Error)
	require.Len(t, actions, 2)
	encoded, err := common.Marshal(actions)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), template.HTML)
	assert.NotContains(t, string(encoded), proof)
}

func TestModerationAuditDefaultsOnlyForNewInstances(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{},
		&model.ContentModerationIncident{}, &model.ContentModerationSuspension{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	session, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "suspension-mail-fixture")
	require.NoError(t, err)
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk := model.ActiveModerationRiskControl().Err() == nil
	previousOptions := common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() {
		version, err := model.ReadRequestPluginConfigVersion(context.Background())
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(context.Background(), version, previousRisk)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
		common.OptionMap = previousOptions
	})
	mailbox := newSecurityMailbox(t)
	waitForDelivery := func() {
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()
			return status["notifications"].Active+status["notifications"].Pending+status["observations"].Active+status["observations"].Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
	}
	t.Cleanup(waitForDelivery)
	newUser := func(name string) model.User {
		user := model.User{Username: name, AffCode: name, Email: name + "@example.test", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 1}
		require.NoError(t, model.DB.Create(&user).Error)
		return user
	}
	logOnly := newUser("smonly")
	policy := fmt.Sprintf(`{"auditEmailOnHit":false,"auditAutoBanEnabled":true,"auditBanThreshold":2,"auditOnlyRecordUsers":[{"userId":%d}],"auditBanEmailTemplate":{"subject":"Suspended {{request_id}}"}}`, logOnly.Id)
	legacy := request_plugin_setting.Instance{ID: "rp_legacy_mail", Name: "Legacy", Plugin: "content-moderation", Enabled: true, Global: true, Config: []byte(policy)}
	encoded, err := common.Marshal([]request_plugin_setting.Instance{legacy})
	require.NoError(t, err)
	version, err := model.SaveRequestPluginConfig(t.Context(), 1, string(encoded))
	require.NoError(t, err)
	version, err = model.SaveModerationRiskControl(t.Context(), version, true)
	require.NoError(t, err)
	const path = "/api/request_plugin/instances"
	routes := gin.New()
	routes.GET(path, middleware.RootAuth(), GetRequestPluginInstances)
	routes.PUT(path, middleware.RootAuth(), UpdateRequestPluginInstances)
	call := func(method string, instances []request_plugin_setting.Instance) gjson.Result {
		payload, err := common.Marshal(requestPluginInstancesRequest{ExpectedVersion: version, Instances: instances})
		require.NoError(t, err)
		request := httptest.NewRequest(method, path, bytes.NewReader(payload))
		request.Header.Set("Authorization", "Bearer "+session.AccessToken)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		return gjson.Get(response.Body.String(), "data")
	}
	legacyView := call(http.MethodGet, nil).Get("instances.0.config")
	assert.Equal(t, gjson.False, legacyView.Get("auditEmailOnBan").Type)
	assert.Equal(t, gjson.False, legacyView.Get("auditStoreExcerpt").Type)
	fresh, optedOut := legacy, legacy
	fresh.ID, fresh.Name = "", "New default"
	optedOut.ID, optedOut.Name = "", "Explicit opt-out"
	optedOut.Config = []byte(strings.TrimSuffix(policy, "}") + `,"auditEmailOnBan":false,"auditStoreExcerpt":false}`)
	saved := call(http.MethodPut, []request_plugin_setting.Instance{legacy, fresh, optedOut})
	require.Equal(t, gjson.True, saved.Get("instances.1.config.auditEmailOnBan").Type)
	assert.Equal(t, gjson.False, saved.Get("instances.0.config.auditEmailOnBan").Type)
	assert.Equal(t, gjson.False, saved.Get("instances.2.config.auditEmailOnBan").Type)
	require.Equal(t, gjson.True, saved.Get("instances.1.config.auditStoreExcerpt").Type)
	assert.Equal(t, gjson.False, saved.Get("instances.0.config.auditStoreExcerpt").Type)
	assert.Equal(t, gjson.False, saved.Get("instances.2.config.auditStoreExcerpt").Type)
	version = saved.Get("config_version").Int()
	instances, _, err := model.ReadRequestPluginConfig(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 3)
	for index := range instances {
		instances[index].Config = []byte(policy)
	}
	call(http.MethodPut, instances)
	instances = request_plugin_setting.GetInstances()
	require.Len(t, instances, 3)
	plugin, ok := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, ok)
	const secret = "sk-synthetic-excerpt-credential"
	const reviewGroup = "Fixture audit delivery group"
	submitted := "Bearer " + secret + " Fixture phrase. " + strings.Repeat("界", 300)
	for _, fixture := range []struct {
		user                        model.User
		instance                    request_plugin_setting.Instance
		disabled, notified, excerpt bool
	}{
		{newUser("smnew"), instances[1], true, true, true},
		{newUser("smopt"), instances[2], true, false, false},
		{newUser("smold"), instances[0], true, false, false},
		{logOnly, instances[1], false, false, true},
	} {
		first, second := fixture.user.Username+"-first", fixture.user.Username+"-second"
		triggeredAt := ""
		for index, requestID := range []string{first, second, second} {
			ctx := context.WithValue(t.Context(), common.RequestIdKey, requestID)
			audit := service.NewModerationAudit(ctx, plugin, &fixture.instance, service.ModerationAuditRequest{UserID: fixture.user.Id, Stage: "ingress", Group: reviewGroup})
			require.NotNil(t, audit)
			audit.CaptureKeyword("Fixture phrase", submitted)
			audit.Record(ctx, "reject", "moderation.keyword", "keyword", false, nil, nil)
			waitForDelivery()
			rows, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: requestID, Limit: 5})
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.Equal(t, fixture.disabled && index > 0, rows[0].AutoDisabled)
			assert.Empty(t, rows[0].HitEmail)
			if fixture.excerpt {
				assert.Equal(t, "[redacted] Fixture phrase. "+strings.Repeat("界", 213), rows[0].InputExcerpt)
			} else {
				assert.Empty(t, rows[0].InputExcerpt)
			}
			if fixture.notified && index > 0 {
				assert.Equal(t, "accepted", rows[0].BanEmail)
				triggeredAt = time.Unix(rows[0].CreatedAt, 0).UTC().Format(time.RFC3339)
			} else {
				assert.Empty(t, rows[0].BanEmail)
			}
		}
		mailbox.mutex.Lock()
		messages := slices.Clone(mailbox.mail[fixture.user.Email])
		mailbox.mutex.Unlock()
		if fixture.notified {
			require.Len(t, messages, 1)
			assert.Contains(t, messages[0], "Subject: =?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte("Suspended "+second))+"?=")
			assert.Contains(t, messages[0], reviewGroup)
			assert.Contains(t, messages[0], triggeredAt)
			assert.Contains(t, messages[0], "2 / 2")
			assert.NotContains(t, messages[0], secret)
		} else {
			assert.Empty(t, messages)
		}
	}
	t.Run("automatic suspension defaults are assigned only on creation", func(t *testing.T) {
		fixtures := []request_plugin_setting.Instance{
			{ID: "rp_legacy_no_ban", Name: "Legacy omitted", Plugin: "content-moderation", Config: []byte(`{}`)},
			{ID: "rp_legacy_zero_ban", Name: "Legacy off", Plugin: "content-moderation", Config: []byte(`{"auditBanHits":0,"auditTotalTimeoutMs":9000}`)},
			{ID: "rp_legacy_custom_ban", Name: "Legacy on", Plugin: "content-moderation", Config: []byte(`{"auditBanHits":7}`)},
			{ID: "rp_explicit_no_ban", Name: "Explicit off", Plugin: "content-moderation", Config: []byte(`{"auditAutoBanEnabled":false,"auditBanHits":7,"auditBanThreshold":12}`)},
		}
		version, err = model.ReadRequestPluginConfigVersion(t.Context())
		require.NoError(t, err)
		raw, err := common.Marshal(fixtures)
		require.NoError(t, err)
		version, err = model.SaveRequestPluginConfig(t.Context(), version, string(raw))
		require.NoError(t, err)
		check := func(instances []request_plugin_setting.Instance, length int) {
			require.Len(t, instances, length)
			for index, expected := range []struct {
				enabled   bool
				threshold int
			}{{false, 10}, {false, 10}, {true, 7}, {false, 12}, {true, 10}, {false, 10}}[:length] {
				settings := service.ReadModerationSuspensionSettings(instances[index].Config)
				assert.Equal(t, expected.enabled, settings.Enabled, instances[index].Name)
				assert.Equal(t, expected.threshold, settings.Threshold, instances[index].Name)
			}
		}
		loaded, _, err := model.ReadRequestPluginConfig(t.Context())
		require.NoError(t, err)
		check(loaded, 4)
		assert.JSONEq(t, string(fixtures[1].Config), string(loaded[1].Config))
		fixtures = append(fixtures,
			request_plugin_setting.Instance{Name: "New default", Plugin: "content-moderation", Config: []byte(`{}`)},
			request_plugin_setting.Instance{Name: "New explicit opt-out", Plugin: "content-moderation", Config: []byte(`{"auditAutoBanEnabled":false}`)})
		saved := call(http.MethodPut, fixtures)
		version = saved.Get("config_version").Int()
		require.Positive(t, version)
		loaded, _, err = model.ReadRequestPluginConfig(t.Context())
		require.NoError(t, err)
		check(loaded, 6)
		assert.EqualValues(t, 9000, gjson.GetBytes(loaded[1].Config, "auditTotalTimeoutMs").Int())
		assert.Zero(t, gjson.GetBytes(loaded[1].Config, "auditBanHits").Int(), "the legacy reader sees the preserved off value")
		assert.EqualValues(t, 7, gjson.GetBytes(loaded[2].Config, "auditBanHits").Int())
		for index := range loaded {
			loaded[index].Config = []byte(`{}`)
		}
		call(http.MethodPut, loaded)
		check(request_plugin_setting.GetInstances(), 6)
	})
}

func TestSitePromptGuardRunsIndependentlyFromModerationInstances(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}, &model.PromptGuardQueueGate{}))
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	session, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "site-prompt-guard-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(session.AccessToken)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}).Error)
	pat, _ := createScopedAccessToken(t, root.Id, time.Now().Add(time.Hour).Unix(), "plugin:write")
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousRisk, previousOptions := model.ActiveModerationRiskControl().Err() == nil, common.OptionMap
	previousFactory := jsplugin.DefaultRegistry.Snapshot().DisabledFactory
	common.OptionMap = make(map[string]string)
	jsplugin.DefaultRegistry.SetDisabledFactoryKeys(append(slices.Clone(previousFactory), "content-moderation"))
	t.Cleanup(func() {
		jsplugin.DefaultRegistry.SetDisabledFactoryKeys(previousFactory)
		ctx := context.Background()
		version, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, version, previousRisk)
		require.NoError(t, err)
		require.NoError(t, model.DB.Where(&model.Option{Key: model.SitePromptGuardOption}).Delete(&model.Option{}).Error)
		require.NoError(t, model.LoadOptionsFromDatabase())
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
		common.OptionMap = previousOptions
	})
	_, installed := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.False(t, installed)
	version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
	require.NoError(t, err)
	const legacy = `[{"id":"rp_legacy_guard","plugin":"content-moderation","name":"Legacy guard","global":true,"enabled":false,"config":{"promptGuardMode":"off"}}]`
	version, err = model.SaveRequestPluginConfig(t.Context(), version, legacy)
	require.NoError(t, err)
	const secret = "fixture-site-guard-secret"
	var scans atomic.Int32
	scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		scans.Add(1)
		assert.Equal(t, "Bearer "+secret, request.Header.Get("Authorization"))
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		assert.NotContains(t, gjson.GetBytes(body, "messages.0.content").Str, "旧旧旧")
		_, _ = io.WriteString(writer, `{"model":"guard-fixture","choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`)
	}))
	t.Cleanup(scanner.Close)
	cache := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	previousCache, previousRedis := common.RDB, common.RedisEnabled
	common.RDB, common.RedisEnabled = cache, true
	t.Cleanup(func() {
		common.RDB, common.RedisEnabled = previousCache, previousRedis
		assert.NoError(t, cache.Close())
	})
	stopWorkers := service.StartPromptGuardWorkers()
	t.Cleanup(func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		assert.NoError(t, stopWorkers(shutdown))
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()
			return status["records"].Active+status["records"].Pending == 0
		}, 3*time.Second, 10*time.Millisecond)
	})
	const path = "/api/request_plugin/moderation/prompt_guard/config"
	const statusPath = "/api/request_plugin/moderation/status"
	routes := gin.New()
	routes.GET(path, middleware.RootAuth(), GetSitePromptGuardConfig)
	routes.GET(statusPath, middleware.RootAuth(), ContentModerationStatus)
	routes.PUT(path, middleware.RootAuth(), UpdateSitePromptGuardConfig)
	routes.PUT("/api/request_plugin/moderation/risk-control", middleware.RootAuth(), UpdateModerationRiskControl)
	call := func(method, address, credential string, body any, proof string) *httptest.ResponseRecorder {
		encoded, err := common.Marshal(body)
		require.NoError(t, err)
		request := httptest.NewRequest(method, address, bytes.NewReader(encoded))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+credential)
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	initial := call(http.MethodGet, path, session.AccessToken, nil, "")
	require.Equal(t, http.StatusOK, initial.Code, initial.Body.String())
	assert.False(t, gjson.Get(initial.Body.String(), "data.configured").Bool())
	assert.EqualValues(t, 32768, gjson.Get(initial.Body.String(), "data.policy.config.promptGuardQueueLimit").Int())
	assert.Equal(t, gjson.True, gjson.Get(initial.Body.String(), "data.policy.config.auditStoreExcerpt").Type)
	assert.True(t, gjson.Get(initial.Body.String(), "data.schema.properties.promptGuardEndpoints").Exists(), "the editor metadata does not depend on the enabled plugin")
	assert.Equal(t, http.StatusForbidden, call(http.MethodGet, path, pat, nil, "").Code)
	updatePolicy := func(mode, key string) service.SitePromptGuardUpdate {
		return service.SitePromptGuardUpdate{ExpectedVersion: version, PolicyJSON: fmt.Sprintf(`{"all_groups":false,"groups":["pro"],"config":{"promptGuardMode":%q,"promptGuardLatestTurnOnly":true,"promptGuardEndpoints":[{"name":"local","url":%q,"key":%q}]}}`, mode, scanner.URL, key)}
	}
	issue := func(update service.SitePromptGuardUpdate) string {
		operation, err := update.Verification()
		require.NoError(t, err)
		return issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	}
	save := func(update service.SitePromptGuardUpdate, confirmed bool, proof string) *httptest.ResponseRecorder {
		return call(http.MethodPut, path, session.AccessToken, struct {
			service.SitePromptGuardUpdate
			Confirm bool `json:"confirm_prompt_guard_blocking"`
		}{update, confirmed}, proof)
	}
	blocking := updatePolicy("blocking", secret)
	assert.Equal(t, http.StatusBadRequest, save(blocking, false, "").Code)
	insecure := blocking
	insecure.PolicyJSON = strings.Replace(insecure.PolicyJSON, scanner.URL, "http://scanner.example.test", 1)
	assert.Contains(t, save(insecure, true, "").Body.String(), "Use HTTPS for Prompt Guard endpoints")
	denied := save(blocking, true, "")
	assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(denied.Body.String(), "code").Str)
	proof := issue(blocking)
	denied = save(updatePolicy("async_audit", secret), false, proof)
	assert.Equal(t, "SECURITY_PROOF_CONTEXT_MISMATCH", gjson.Get(denied.Body.String(), "code").Str)
	installedPolicy := save(blocking, true, proof)
	require.Equal(t, http.StatusOK, installedPolicy.Code, installedPolicy.Body.String())
	assert.Equal(t, "[stored key]", gjson.Get(installedPolicy.Body.String(), "data.policy.config.promptGuardEndpoints.0.key").Str)
	assert.True(t, gjson.Get(installedPolicy.Body.String(), "data.policy.config.promptGuardLatestTurnOnly").Bool())
	assert.Equal(t, gjson.True, gjson.Get(installedPolicy.Body.String(), "data.policy.config.auditStoreExcerpt").Type)
	assert.NotContains(t, installedPolicy.Body.String(), secret)
	assert.NotContains(t, installedPolicy.Body.String(), "guard-key:v1:")
	assert.Equal(t, http.StatusConflict, save(blocking, true, proof).Code)
	version = gjson.Get(installedPolicy.Body.String(), "data.config_version").Int()
	require.NoError(t, model.LoadOptionsFromDatabase())
	const simpleBody = `{"model":"gpt-fixture","input":"Synthetic test prompt"}`
	longBody := `{"model":"gpt-fixture","input":[{"role":"user","content":"` + strings.Repeat("旧", service.ModerationObservationMaxBytes/3+1) + `"},{"role":"assistant","content":"Use a small pot"},{"role":"user","content":"Synthetic test prompt"}]}`
	relayIngress := func(id, group, body string, socket bool) *types.NewAPIError {
		console, _ := gin.CreateTestContext(httptest.NewRecorder())
		ctx := context.WithValue(t.Context(), common.RequestIdKey, id)
		console.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body)).WithContext(ctx)
		console.Request.Header.Set("Content-Type", "application/json")
		console.Set("id", root.Id)
		console.Set("token_id", 22)
		console.Set("group", group)
		console.Set("original_model", "gpt-fixture")
		if socket {
			_, _, _, apiErr := requestplugin.SocketIngress(console, types.RelayFormatOpenAIResponses, true, "")
			return apiErr
		}
		_, _, apiErr := requestplugin.Ingress(console, types.RelayFormatOpenAIResponses)
		return apiErr
	}
	assert.Nil(t, relayIngress("other-group", "default", longBody, false))
	assert.Zero(t, scans.Load())
	for _, socket := range []bool{false, true} {
		blocked := relayIngress(fmt.Sprintf("site-guard-block-%t", socket), "pro", longBody, socket)
		require.NotNil(t, blocked)
		assert.Equal(t, http.StatusForbidden, blocked.StatusCode)
		assert.Equal(t, service.PromptGuardBlocked, string(blocked.GetErrorCode()))
	}
	assert.EqualValues(t, 2, scans.Load())
	unreadable := requestplugin.NewPlan().Run(t.Context(), requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses",
		Group: "pro", User: jsplugin.TransformUser{ID: root.Id}})
	require.NotNil(t, unreadable.Rejected, "a blocking policy does not forward an unreadable request as audited")
	assert.Equal(t, service.PromptGuardInvalid, unreadable.Rejected.Code)
	assert.EqualValues(t, 2, scans.Load())
	version, err = model.SaveModerationRiskControl(t.Context(), version, false)
	require.NoError(t, err)
	assert.Nil(t, relayIngress("paused", "pro", simpleBody, false))
	assert.EqualValues(t, 2, scans.Load())
	draft := requestplugin.DryRun(t.Context(), requestplugin.DryRunInput{Format: "openai_responses", Path: "/v1/responses", Group: "pro", Model: "gpt-fixture",
		User: jsplugin.TransformUser{ID: root.Id}, Body: []byte(`{"input":"Synthetic prompt for isolated audit"}`)})
	require.NotNil(t, draft.Rejected, "diagnostics can test the site policy while the master is off")
	assert.Equal(t, service.PromptGuardBlocked, draft.Rejected.Code)
	assert.EqualValues(t, 3, scans.Load())
	denied = call(http.MethodPut, "/api/request_plugin/moderation/risk-control", session.AccessToken,
		gin.H{"expected_config_version": version, "risk_control_enabled": true}, "")
	assert.Equal(t, "prompt_audit_blocking_confirmation_required", gjson.Get(denied.Body.String(), "code").Str)
	async := updatePolicy("async_audit", "[stored key]")
	stored := save(async, false, issue(async))
	require.Equal(t, http.StatusOK, stored.Code, stored.Body.String())
	version = gjson.Get(stored.Body.String(), "data.config_version").Int()
	_, err = model.SaveModerationRiskControl(t.Context(), version, true)
	require.NoError(t, err)
	assert.Nil(t, relayIngress("site-guard-async-proof", "pro", simpleBody, false), "background rules never reject at ingress")
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "site-guard-async-proof", Limit: 1})
		if assert.NoError(check, err) && assert.Len(check, rows, 1) {
			assert.Equal(check, model.SitePromptGuardInstanceID, rows[0].InstanceID)
			assert.Equal(check, service.PromptGuardEngine, rows[0].Engine)
			assert.Equal(check, "observe", rows[0].Mode)
			assert.Equal(check, model.ModerationAuditHit, rows[0].Decision)
			assert.Equal(check, "[redacted]", rows[0].InputExcerpt)
		}
	}, 8*time.Second, 20*time.Millisecond)
	assert.EqualValues(t, 4, scans.Load())
	runtimePoll := call(http.MethodGet, statusPath+"?runtime_only=1", session.AccessToken, nil, "")
	require.Equal(t, http.StatusOK, runtimePoll.Code, runtimePoll.Body.String())
	runtimeSnapshot := gjson.Get(runtimePoll.Body.String(), "data")
	assert.True(t, runtimeSnapshot.Get("runtime_only").Bool())
	assert.False(t, runtimeSnapshot.Get("prompt_guard_runtime").Exists(), "polling does not load durable job counts")
	assert.Equal(t, model.ActiveSitePromptGuardActivation().ConfigVersion, runtimeSnapshot.Get("prompt_guard_telemetry.active_config_version").Int())
	assert.Positive(t, runtimeSnapshot.Get("prompt_guard_telemetry.guard_metrics.latency_count").Int())
	assert.True(t, runtimeSnapshot.Get("prompt_guard_telemetry.guard_metrics.latency_p95_ms").Exists())
	snapshot, err := model.ReadRequestPluginConfigSnapshot(t.Context())
	require.NoError(t, err)
	require.Len(t, snapshot.Instances, 1)
	assert.Equal(t, "rp_legacy_guard", snapshot.Instances[0].ID)
	assert.False(t, snapshot.Instances[0].Enabled)
	assert.NotContains(t, string(snapshot.SitePromptGuard.Config), secret)
	t.Run("saving an existing policy without the preview option keeps previews off", func(t *testing.T) {
		legacyPolicy := *snapshot.SitePromptGuard
		var legacyConfig map[string]any
		require.NoError(t, common.Unmarshal(legacyPolicy.Config, &legacyConfig))
		delete(legacyConfig, "auditStoreExcerpt")
		legacyPolicy.Config, err = common.Marshal(legacyConfig)
		require.NoError(t, err)
		version, err = model.SaveSitePromptGuard(t.Context(), snapshot.Version, legacyPolicy)
		require.NoError(t, err)
		loaded := call(http.MethodGet, path, session.AccessToken, nil, "")
		require.Equal(t, http.StatusOK, loaded.Code)
		assert.Equal(t, gjson.False, gjson.Get(loaded.Body.String(), "data.policy.config.auditStoreExcerpt").Type)
		update := updatePolicy("async_audit", "[stored key]")
		resaved := save(update, false, issue(update))
		require.Equal(t, http.StatusOK, resaved.Code, resaved.Body.String())
		assert.Equal(t, gjson.False, gjson.Get(resaved.Body.String(), "data.policy.config.auditStoreExcerpt").Type)
		snapshot, err = model.ReadRequestPluginConfigSnapshot(t.Context())
		require.NoError(t, err)
	})

	t.Run("degraded_blocking_preserves_scope_and_can_be_repaired", func(t *testing.T) {
		const riskPath = "/api/request_plugin/moderation/risk-control"
		version, err = model.SaveModerationLogOnlyUsers(t.Context(), snapshot.Version, []int{root.Id})
		require.NoError(t, err)
		require.True(t, model.ModerationLogOnlyUser(root.Id))
		version++
		blocking := strings.Replace(string(snapshot.SitePromptGuard.Config), `"promptGuardMode":"async_audit"`, `"promptGuardMode":"blocking"`, 1)
		policy := *snapshot.SitePromptGuard
		policy.Config = []byte(blocking)
		encoded, err := common.Marshal(policy)
		require.NoError(t, err)
		invalidPolicy := policy
		invalidPolicy.Config = []byte(strings.Replace(blocking, `"promptGuardQueueLimit":32768`, `"promptGuardQueueLimit":100001`, 1))
		require.NotEqual(t, policy.Config, invalidPolicy.Config)
		invalidEncoded, err := common.Marshal(invalidPolicy)
		require.NoError(t, err)
		guardOption := model.Option{Key: model.SitePromptGuardOption}
		t.Cleanup(func() {
			assert.NoError(t, model.DB.Where(&model.Option{Key: model.ModerationLogOnlyUsersOption}).Delete(&model.Option{}).Error)
			assert.NoError(t, model.DB.Model(&guardOption).Update("value", string(encoded)).Error)
			assert.NoError(t, model.LoadOptionsFromDatabase())
		})
		require.NoError(t, model.DB.Model(&guardOption).Update("value", string(invalidEncoded)).Error)
		require.NoError(t, model.DB.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", fmt.Sprint(version)).Error)
		require.ErrorIs(t, model.LoadOptionsFromDatabase(), model.ErrInvalidSitePromptGuard)
		revision := model.ActiveRequestPluginConfigRevision()
		assert.Equal(t, version, revision.Version, "the validated content rules are current even when Prompt Guard is not")
		assert.Equal(t, version, revision.ExpectedVersion)
		require.True(t, revision.BlockingActivationDegraded)
		status := call(http.MethodGet, statusPath, session.AccessToken, nil, "")
		require.Equal(t, http.StatusOK, status.Code, status.Body.String())
		assert.Equal(t, "blocking", gjson.Get(status.Body.String(), "data.prompt_guard_runtime.effective_mode").Str)
		assert.Equal(t, "blocking_activation_degraded", gjson.Get(status.Body.String(), "data.prompt_guard_runtime.health_reason").Str)
		assert.Nil(t, relayIngress("unaffected-scope", "default", simpleBody, false))
		for _, socket := range []bool{false, true} {
			failure := relayIngress(fmt.Sprintf("degraded-%t", socket), "pro", simpleBody, socket)
			require.NotNil(t, failure, "the content moderation allowlist does not bypass site Prompt Guard")
			assert.Equal(t, http.StatusServiceUnavailable, failure.StatusCode)
			assert.Equal(t, service.PromptGuardUnavailable, string(failure.GetErrorCode()))
			assert.True(t, failure.IsLocalContentAudit())
		}
		task, _ := gin.CreateTestContext(httptest.NewRecorder())
		task.Request = httptest.NewRequest(http.MethodPost, "/v1/videos", strings.NewReader(`{"model":"fixture","prompt":"Test request"}`))
		task.Request.Header.Set("Content-Type", "application/json")
		task.Set("id", root.Id)
		task.Set("group", "pro")
		task.Request.Header.Set(service.PromptGuardProofHeader, "not-a-valid-proof")
		_, _, _, failure := requestplugin.SubmitIngress(task, types.RelayFormatTask, "fixture")
		require.NotNil(t, failure)
		local := requestplugin.TaskContentAuditError(requestplugin.TaskError(failure))
		require.NotNil(t, local)
		assert.Equal(t, service.PromptGuardUnavailable, string(local.GetErrorCode()))

		realtime := gin.New()
		realtime.GET("/v1/realtime", func(console *gin.Context) {
			console.Set("id", root.Id)
			console.Set("group", "pro")
			Relay(console, types.RelayFormatOpenAIRealtime)
		})
		server := httptest.NewServer(realtime)
		t.Cleanup(server.Close)
		ws, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/realtime", nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = ws.Close() })
		require.NoError(t, ws.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, event, err := ws.ReadMessage()
		require.NoError(t, err)
		assert.Equal(t, "error", gjson.GetBytes(event, "type").Str)
		assert.Equal(t, service.PromptGuardUnavailable, gjson.GetBytes(event, "error.code").Str)

		require.NoError(t, model.DB.Model(&guardOption).Update("value", "unreadable policy").Error)
		require.ErrorIs(t, model.LoadOptionsFromDatabase(), model.ErrInvalidSitePromptGuard)
		assert.True(t, model.ActiveSitePromptGuardActivation().DegradedFor("pro"), "malformed raw data retains a previously established blocking intent")
		assert.False(t, model.ActiveSitePromptGuardActivation().DegradedFor("default"))
		broken := call(http.MethodGet, path, session.AccessToken, nil, "")
		require.Equal(t, http.StatusOK, broken.Code, broken.Body.String())
		assert.Equal(t, "invalid_site_prompt_guard", gjson.Get(broken.Body.String(), "data.policy_load_error").Str)
		assert.Equal(t, version, gjson.Get(broken.Body.String(), "data.config_version").Int())
		assert.NotContains(t, broken.Body.String(), secret)
		paused := call(http.MethodPut, riskPath, session.AccessToken, gin.H{"risk_control_enabled": false, "expected_config_version": version}, "")
		require.Equal(t, http.StatusOK, paused.Code, paused.Body.String())
		version = gjson.Get(paused.Body.String(), "data.config_version").Int()
		assert.False(t, model.ActiveRequestPluginConfigRevision().RiskControlEnabled)
		assert.False(t, model.ActiveSitePromptGuardActivation().Degraded)
		assert.Nil(t, relayIngress("paused-with-malformed-config", "pro", simpleBody, false))
		require.NoError(t, model.LoadOptionsFromDatabase())
		assert.False(t, model.ActiveSitePromptGuardActivation().Degraded, "a peer reload also observes the emergency pause")
		resume := call(http.MethodPut, riskPath, session.AccessToken, gin.H{"risk_control_enabled": true, "expected_config_version": version, "confirm_prompt_guard_blocking": true}, "")
		assert.Equal(t, http.StatusInternalServerError, resume.Code, "a shared enable must not activate an unreadable policy")
		actualVersion, err := model.ReadRequestPluginConfigVersion(t.Context())
		require.NoError(t, err)
		assert.Equal(t, version, actualVersion)
		replacement := updatePolicy("off", secret)
		assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(save(replacement, false, "").Body.String(), "code").Str)
		repaired := save(replacement, false, issue(replacement))
		require.Equal(t, http.StatusOK, repaired.Code, repaired.Body.String())
		assert.False(t, gjson.Get(repaired.Body.String(), "data.policy_load_error").Exists())
		assert.False(t, gjson.Get(repaired.Body.String(), "data.risk_control_enabled").Bool(), "repair does not resume production policy")
		assert.Equal(t, gjson.False, gjson.Get(repaired.Body.String(), "data.policy.config.auditStoreExcerpt").Type)
		assert.Empty(t, model.ActiveRequestPluginConfigRevision().LoadError)
		assert.EqualValues(t, 4, scans.Load(), "no request consulted the stale scanner or the broken config")
	})

	for _, fixture := range []struct {
		name string
		peer bool
	}{
		{name: "root_can_update_site_guard_with_an_unreadable_mail_catalog"},
		{name: "peer_applies_committed_site_guard_changes_with_an_unreadable_mail_catalog", peer: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := t.Context()
			before, err := model.ReadRequestPluginConfigSnapshot(ctx)
			require.NoError(t, err)
			version = before.Version
			if !before.RiskControlEnabled {
				version, err = model.SaveModerationRiskControl(ctx, version, true)
				require.NoError(t, err)
			}
			blocking := updatePolicy("blocking", secret)
			armed := save(blocking, true, issue(blocking))
			require.Equal(t, http.StatusOK, armed.Code, armed.Body.String())
			version = gjson.Get(armed.Body.String(), "data.config_version").Int()
			current, err := model.ReadRequestPluginConfigSnapshot(ctx)
			require.NoError(t, err)
			require.NotNil(t, current.SitePromptGuard)
			require.NotNil(t, relayIngress("site-stop-armed", "pro", simpleBody, false))
			scansBeforeOff := scans.Load()
			gate := model.ActiveModerationRiskControl()
			guardGate := model.ActiveSitePromptGuardActivation().GuardControl
			require.NoError(t, guardGate.Err())
			malformed := model.Option{Key: model.ModerationMailTemplatesOption, Value: "unreadable mail catalog fixture"}
			t.Cleanup(func() {
				require.NoError(t, model.DB.Where(&model.Option{Key: malformed.Key}).Delete(&model.Option{}).Error)
				require.NoError(t, model.LoadOptionsFromDatabase())
			})
			next := version + 1
			if fixture.peer {
				pausedPolicy := *current.SitePromptGuard
				pausedPolicy.Config = bytes.Replace(pausedPolicy.Config, []byte(`"promptGuardMode":"blocking"`), []byte(`"promptGuardMode":"off"`), 1)
				encoded, err := common.Marshal(pausedPolicy)
				require.NoError(t, err)
				guardOption := model.Option{Key: model.SitePromptGuardOption}
				versionOption := model.Option{Key: model.RequestPluginConfigVersionOption}
				require.NoError(t, model.DB.Transaction(func(tx *gorm.DB) error {
					if err := tx.Model(&guardOption).Update("value", string(encoded)).Error; err != nil {
						return err
					}
					if err := tx.Model(&versionOption).Update("value", fmt.Sprint(next)).Error; err != nil {
						return err
					}
					return tx.Create(&malformed).Error
				}))
				require.ErrorIs(t, model.RefreshRequestPluginConfig(ctx, next), model.ErrInvalidModerationMailTemplates)
			} else {
				require.NoError(t, model.DB.Create(&malformed).Error)
				configView := call(http.MethodGet, path, session.AccessToken, nil, "")
				assert.Equal(t, http.StatusOK, configView.Code, configView.Body.String())
				assert.Equal(t, version, gjson.Get(configView.Body.String(), "data.config_version").Int())
				assert.NotContains(t, configView.Body.String(), secret)
				replacement := updatePolicy("off", "[stored key]")
				assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(save(replacement, false, "").Body.String(), "code").Str)
				stale := replacement
				stale.ExpectedVersion--
				assert.Equal(t, http.StatusConflict, save(stale, false, "").Code)
				proof := issue(replacement)
				result := save(replacement, false, proof)
				assert.Equal(t, http.StatusOK, result.Code, result.Body.String())
				assert.Equal(t, next, gjson.Get(result.Body.String(), "data.config_version").Int())
				assert.True(t, gjson.Get(result.Body.String(), "data.risk_control_enabled").Bool())
				assert.Equal(t, http.StatusConflict, save(replacement, false, proof).Code)
			}
			activation := model.ActiveSitePromptGuardActivation()
			assert.True(t, activation.Configured, "site off must not reactivate legacy Prompt Guard")
			assert.False(t, activation.Degraded)
			assert.True(t, activation.Instance == nil || !activation.Instance.Enabled)
			assert.Equal(t, next, model.ActiveRequestPluginConfigRevision().ExpectedVersion)
			assert.Equal(t, "invalid_moderation_mail_templates", model.ActiveRequestPluginConfigRevision().LoadError)
			assert.Same(t, gate, model.ActiveModerationRiskControl(), "the site stop is not a global pause")
			assert.NoError(t, gate.Err())
			assert.ErrorIs(t, guardGate.Err(), context.Canceled)
			assert.Nil(t, relayIngress("site-stop-http", "pro", simpleBody, false))
			assert.Nil(t, relayIngress("site-stop-socket", "pro", simpleBody, true))
			assert.Equal(t, scansBeforeOff, scans.Load())
			persisted, err := model.ReadRequestPluginConfigSnapshot(ctx)
			require.ErrorIs(t, err, model.ErrInvalidModerationMailTemplates)
			require.NotNil(t, persisted.SitePromptGuard)
			assert.Equal(t, "off", gjson.GetBytes(persisted.SitePromptGuard.Config, "promptGuardMode").Str)
			assert.Equal(t, current.Instances, persisted.Instances)
			version = next
			if !fixture.peer {
				resume := updatePolicy("blocking", "[stored key]")
				assert.Equal(t, http.StatusBadRequest, save(resume, false, "").Code)
				assert.Equal(t, "SECURITY_PROOF_REQUIRED", gjson.Get(save(resume, true, "").Body.String(), "code").Str)
				result := save(resume, true, issue(resume))
				require.Equal(t, http.StatusOK, result.Code, result.Body.String())
				assert.NotContains(t, result.Body.String(), secret)
				assert.Equal(t, next+1, gjson.Get(result.Body.String(), "data.config_version").Int())
			} else {
				encoded, err := common.Marshal(current.SitePromptGuard)
				require.NoError(t, err)
				require.NoError(t, model.DB.Model(&model.Option{Key: model.SitePromptGuardOption}).Update("value", string(encoded)).Error)
				require.NoError(t, model.DB.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", fmt.Sprint(next+1)).Error)
				require.ErrorIs(t, model.RefreshRequestPluginConfig(ctx, next+1), model.ErrInvalidModerationMailTemplates)
			}
			version++
			activation = model.ActiveSitePromptGuardActivation()
			require.NotNil(t, activation.Instance)
			assert.False(t, activation.Degraded, "a valid site policy does not depend on the mail catalog")
			assert.Equal(t, version, model.RequestPluginInstanceConfigVersion(*activation.Instance))
			assert.Equal(t, current.Version, model.ActiveRequestPluginConfigRevision().Version)
			assert.Equal(t, "invalid_moderation_mail_templates", model.ActiveRequestPluginConfigRevision().LoadError)
			assert.Same(t, gate, model.ActiveModerationRiskControl())
			assert.Nil(t, relayIngress("site-update-outside-scope", "default", simpleBody, false))
			failure := relayIngress("site-update-blocking", "pro", simpleBody, fixture.peer)
			require.NotNil(t, failure)
			assert.Equal(t, service.PromptGuardBlocked, string(failure.GetErrorCode()))
			assert.Equal(t, scansBeforeOff+1, scans.Load())
			status := call(http.MethodGet, statusPath, session.AccessToken, nil, "")
			require.Equal(t, http.StatusOK, status.Code)
			report := gjson.Parse(status.Body.String()).Get("data")
			assert.Equal(t, "invalid_moderation_mail_templates", report.Get("config_load_error").Str)
			assert.Equal(t, "running", report.Get("prompt_guard_runtime.status").Str)
			assert.Equal(t, "blocking", report.Get("prompt_guard_runtime.effective_mode").Str)
			assert.Equal(t, version, report.Get("prompt_guard_runtime.active_config_version").Int())
			if !fixture.peer {
				async := updatePolicy("async_audit", "[stored key]")
				result := save(async, false, issue(async))
				require.Equal(t, http.StatusOK, result.Code, result.Body.String())
				version++
				const backgroundRequest = "site-update-async"
				assert.Nil(t, relayIngress(backgroundRequest, "pro", simpleBody, false))
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(ctx, model.ContentModerationAuditFilter{RequestID: backgroundRequest, Limit: 1})
					if assert.NoError(check, err) && assert.Len(check, rows, 1) {
						assert.Equal(check, version, rows[0].GuardConfigVersion)
						assert.Equal(check, model.ModerationAuditHit, rows[0].Decision)
					}
				}, 8*time.Second, 20*time.Millisecond)
			}
		})
	}

	t.Run("content_moderation_remains_current_with_an_invalid_site_policy", func(t *testing.T) {
		ctx := t.Context()
		const instancePath = "/api/request_plugin/instances"
		const keysPath = "/api/request_plugin/moderation/keys"
		const instanceID = "rp_content_isolation"
		routes.PUT(instancePath, middleware.RootAuth(), UpdateRequestPluginInstances)
		routes.GET(keysPath, middleware.RootAuth(), GetModerationProviderKeys)
		routes.GET("/api/request_plugin/moderation/allowlist", middleware.RootAuth(), ListModerationAllowlist)
		routes.GET("/api/request_plugin/moderation/cyber-session", middleware.RootAuth(), GetCyberSessionPolicy)
		routes.GET("/api/request_plugin/moderation/proxies", middleware.RootAuth(), ListModerationProxies)
		routes.GET("/api/request_plugin/moderation/mail-template", middleware.RootAuth(), GetModerationMailTemplate)
		routes.POST(keysPath+"/probe", middleware.RootAuth(), ProbeContentModerationKeys)
		disabled := jsplugin.DefaultRegistry.Snapshot().DisabledFactory
		jsplugin.DefaultRegistry.SetDisabledFactoryKeys(slices.DeleteFunc(slices.Clone(disabled), func(key string) bool { return key == "content-moderation" }))
		t.Cleanup(func() { jsplugin.DefaultRegistry.SetDisabledFactoryKeys(disabled) })
		_, available := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
		require.True(t, available)

		guardOption := model.Option{Key: model.SitePromptGuardOption}
		require.NoError(t, model.DB.Where(&guardOption).Take(&guardOption).Error)
		t.Cleanup(func() {
			assert.NoError(t, model.DB.Model(&model.Option{Key: guardOption.Key}).Update("value", guardOption.Value).Error)
			assert.NoError(t, model.LoadOptionsFromDatabase())
		})
		version, err = model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		version++
		const broken = `{"all_groups":false,"groups":["pro"],"config":{"promptGuardMode":"blocking","promptGuardQueueLimit":100001}}`
		require.NoError(t, model.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.Option{Key: guardOption.Key}).Update("value", broken).Error; err != nil {
				return err
			}
			return tx.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", fmt.Sprint(version)).Error
		}))
		require.ErrorIs(t, model.RefreshRequestPluginConfig(ctx, version), model.ErrInvalidSitePromptGuard)
		assert.Equal(t, version, model.ActiveRequestPluginConfigRevision().Version)
		var probes atomic.Int32
		const providerKey = "reverse-isolation-probe-fixture"
		provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			probes.Add(1)
			assert.Equal(t, "/v1/moderations", request.URL.Path)
			assert.Equal(t, "Bearer "+providerKey, request.Header.Get("Authorization"))
			writer.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(writer, `{"model":"fixture-moderator","results":[{"flagged":false,"category_scores":{"violence":0}}]}`)
		}))
		t.Cleanup(provider.Close)
		const rejectionMessage = "Fixture content refusal"
		body, err := common.Marshal(map[string]any{"url": provider.URL + "/v1/moderations", "apiKey": providerKey, "auditKeywordMode": "keyword_only",
			"auditKeywords": "fixture review marker", "blockMessage": rejectionMessage, "auditAutoBanEnabled": false, "auditEmailOnHit": false})
		require.NoError(t, err)
		instance := request_plugin_setting.Instance{ID: instanceID, Name: "Independent fixture", Plugin: "content-moderation", Enabled: true, Global: true, Config: body}
		request := requestPluginInstancesRequest{ExpectedVersion: version, Instances: []request_plugin_setting.Instance{instance}}
		stale := request
		stale.ExpectedVersion--
		assert.Equal(t, http.StatusConflict, call(http.MethodPut, instancePath, session.AccessToken, stale, "").Code)
		saved := call(http.MethodPut, instancePath, session.AccessToken, request, "")
		require.Equal(t, http.StatusOK, saved.Code, saved.Body.String())
		assert.NotContains(t, saved.Body.String(), providerKey)
		version++
		assert.Equal(t, version, gjson.Get(saved.Body.String(), "data.config_version").Int())
		assert.True(t, gjson.Get(saved.Body.String(), "data.site_prompt_guard_configured").Bool())
		var stored model.Option
		require.NoError(t, model.DB.Where(&model.Option{Key: guardOption.Key}).Take(&stored).Error)
		assert.Equal(t, broken, stored.Value, "saving just content rules never changes or clears the damaged guard policy")
		status := call(http.MethodGet, statusPath, session.AccessToken, nil, "")
		require.Equal(t, http.StatusOK, status.Code)
		report := gjson.Parse(status.Body.String()).Get("data")
		assert.Equal(t, "invalid_site_prompt_guard", report.Get("config_load_error").Str)
		assert.Equal(t, version, report.Get("active_config_version").Int())
		assert.True(t, report.Get("can_probe_keys").Bool())
		assert.Equal(t, "blocking_activation_degraded", report.Get("prompt_guard_runtime.health_reason").Str)
		failure := relayIngress("independent-content-keyword", "default", `{"model":"gpt-fixture","input":"fixture review marker"}`, false)
		require.NotNil(t, failure)
		assert.Equal(t, types.ErrorCodeContentPolicyViolation, failure.GetErrorCode())
		assert.Contains(t, failure.Error(), rejectionMessage)
		guardFailure := relayIngress("independent-content-guard-scope", "pro", simpleBody, true)
		require.NotNil(t, guardFailure)
		assert.Equal(t, service.PromptGuardUnavailable, string(guardFailure.GetErrorCode()))
		assert.Zero(t, probes.Load(), "keyword decisions do not contact the audit provider")
		for _, address := range []string{keysPath + "?instance_id=" + instanceID, "/api/request_plugin/moderation/allowlist", "/api/request_plugin/moderation/cyber-session", "/api/request_plugin/moderation/proxies",
			"/api/request_plugin/moderation/mail-template?event=" + model.ModerationMailHit + "&locale=en"} {
			view := call(http.MethodGet, address, session.AccessToken, nil, "")
			assert.Equal(t, http.StatusOK, view.Code, address)
		}
		probe := call(http.MethodPost, keysPath+"/probe", session.AccessToken, gin.H{"instance_id": instanceID, "expected_config_version": version, "expected_node": common.NodeName}, "")
		require.Equal(t, http.StatusOK, probe.Code, probe.Body.String())
		assert.Equal(t, "ok", gjson.Get(probe.Body.String(), "data.keys.0.result").Str)
		assert.NotContains(t, probe.Body.String(), providerKey)
		assert.EqualValues(t, 1, probes.Load())

		active := request_plugin_setting.GetInstances()
		require.Len(t, active, 1)
		const peerMessage = "Fixture peer refusal"
		active[0].Config = bytes.Replace(active[0].Config, []byte(rejectionMessage), []byte(peerMessage), 1)
		encoded, err := common.Marshal(active)
		require.NoError(t, err)
		version++
		require.NoError(t, model.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.Option{Key: request_plugin_setting.InstancesOption}).Update("value", string(encoded)).Error; err != nil {
				return err
			}
			return tx.Model(&model.Option{Key: model.RequestPluginConfigVersionOption}).Update("value", fmt.Sprint(version)).Error
		}))
		require.ErrorIs(t, model.RefreshRequestPluginConfig(ctx, version), model.ErrInvalidSitePromptGuard)
		assert.Equal(t, version, model.RequestPluginInstanceConfigVersion(active[0]))
		peerFailure := relayIngress("peer-independent-content-keyword", "default", `{"model":"gpt-fixture","input":"fixture review marker"}`, false)
		require.NotNil(t, peerFailure)
		assert.Equal(t, types.ErrorCodeContentPolicyViolation, peerFailure.GetErrorCode())
		assert.Contains(t, peerFailure.Error(), peerMessage)
	})
}

func TestPromptGuardAuditInputRequiresAOneUseProofForTheSelectedEvent(t *testing.T) {
	root, _ := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.PromptGuardJob{}))
	enableModerationRiskControlFixture(t)
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{root.Id})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := model.SaveModerationLogOnlyUsers(context.Background(), version, []int{})
		require.NoError(t, err)
	})
	require.NoError(t, model.DB.Model(root).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(root.Id))
	browser, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "guard-audit-fixture")
	require.NoError(t, err)
	other, err := service.CreateLoginSession(root.Id, "password", "127.0.0.1", "another-guard-audit-fixture")
	require.NoError(t, err)
	identity, err := service.ParseAccessToken(browser.AccessToken)
	require.NoError(t, err)
	twoFA := model.TwoFA{UserId: root.Id, Secret: "JBSWY3DPEHPK3PXP", IsEnabled: true}
	require.NoError(t, model.DB.Create(&twoFA).Error)

	const inputText = "🌿 Water the garden at dawn, not at noon."
	classifier := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(response, `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`)
	}))
	t.Cleanup(classifier.Close)
	plugin, _ := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.NotNil(t, plugin)
	instance := request_plugin_setting.Instance{ID: "guard-input-fixture", Plugin: "content-moderation", Enabled: true,
		Config: []byte(fmt.Sprintf(`{"promptGuardMode":"blocking","promptGuardRecordPass":true,"promptGuardEndpoints":[{"name":"fixture","url":%q}]}`, classifier.URL))}
	const requestID = "guard-input-fixture-request"
	decision := service.StartPromptGuard(context.WithValue(t.Context(), common.RequestIdKey, requestID), plugin, &instance, service.PromptGuardInput{
		ModerationAuditRequest: service.ModerationAuditRequest{Stage: "ingress", UserID: root.Id}, Format: "openai", Path: "/v1/chat/completions", Username: root.Username,
		Body: []byte(fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, inputText)),
	})
	require.NotNil(t, decision, "site allowlisting does not downgrade independent synchronous Prompt Guard")
	require.Empty(t, (<-decision).Code)
	var auditID int
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) && assert.True(probe, rows[0].HasFullPrompt) {
			auditID = rows[0].ID
		}
	}, 3*time.Second, 10*time.Millisecond)
	const base = "/api/request_plugin/moderation/audits"
	router := gin.New()
	router.GET(base, middleware.RootAuth(), ListContentModerationAudits)
	router.GET(base+"/:id", middleware.RootAuth(), GetContentModerationAudit)
	router.POST(base+"/:id/full_prompt", middleware.RootAuth(), ReadPromptGuardAuditInput)
	call := func(method, path, session, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.Header.Set("Authorization", "Bearer "+session)
		request.Header.Set("X-Security-Proof", proof)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	readPath := fmt.Sprintf("%s/%d/full_prompt", base, auditID)
	list := call(http.MethodGet, base+"?request_id="+requestID, browser.AccessToken, "")
	require.Equal(t, http.StatusOK, list.Code)
	assert.True(t, gjson.Get(list.Body.String(), "data.items.0.has_full_prompt").Bool())
	row := gjson.Get(list.Body.String(), "data.items.0")
	assert.Equal(t, "openai_chat_completions", row.Get("guard_protocol").Str)
	assert.Equal(t, "http", row.Get("guard_transport").Str)
	assert.False(t, row.Get("guard_provider").Exists(), "a provider is not known at pre-routing ingress")
	assert.Equal(t, root.Username, row.Get("guard_username").Str)
	assert.EqualValues(t, len([]rune(inputText)), row.Get("guard_prompt_length").Int())
	assert.EqualValues(t, 1, row.Get("guard_message_count").Int())
	assert.Positive(t, row.Get("guard_job_id").Int())
	assert.Equal(t, "allow", row.Get("guard_action").Str)
	assert.Equal(t, "[]", row.Get("issue_summaries").Raw)
	assert.False(t, row.Get("guard_category_facts").Exists())
	assert.NotContains(t, list.Body.String(), inputText)
	assert.False(t, gjson.Get(list.Body.String(), "data.items.0.full_prompt").Exists())
	t.Run("exact event detail requires a root session and never returns the full input", func(t *testing.T) {
		now := time.Now().Unix()
		sibling := model.ContentModerationAudit{EventKey: "guard-detail-sibling", RequestID: requestID, InstanceID: instance.ID,
			UserID: root.Id, Engine: service.PromptGuardEngine, Stage: "subsequent_turn", Mode: "observe", Decision: model.ModerationAuditPass,
			InputExcerpt: "A different event for the same request", CreatedAt: now, ExpiresAt: now + 3600}
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &sibling))
		expired := sibling
		expired.ID, expired.EventKey, expired.ExpiresAt = 0, "guard-detail-expired", now-1
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &expired))
		admin := model.User{Username: "guard-detail-admin", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "gda"}
		require.NoError(t, model.DB.Create(&admin).Error)
		adminSession, err := service.CreateLoginSession(admin.Id, "password", "127.0.0.1", "guard-detail-admin")
		require.NoError(t, err)
		pat, _ := createScopedAccessToken(t, root.Id, now+3600, "plugin:write")
		detailPath := fmt.Sprintf("%s/%d", base, auditID)
		for _, denied := range []struct {
			token  string
			status int
		}{{"", http.StatusUnauthorized}, {adminSession.AccessToken, http.StatusForbidden}, {pat, http.StatusForbidden}} {
			response := call(http.MethodGet, detailPath, denied.token, "")
			assert.Equal(t, denied.status, response.Code)
			assert.NotContains(t, response.Body.String(), requestID)
			assert.NotContains(t, response.Body.String(), inputText)
		}
		detail := call(http.MethodGet, detailPath, browser.AccessToken, "")
		require.Equal(t, http.StatusOK, detail.Code, detail.Body.String())
		assert.Equal(t, "no-store", detail.Header().Get("Cache-Control"))
		assert.JSONEq(t, row.Raw, gjson.Get(detail.Body.String(), "data").Raw)
		assert.NotContains(t, detail.Body.String(), sibling.InputExcerpt)
		assert.NotContains(t, detail.Body.String(), inputText)
		assert.False(t, gjson.Get(detail.Body.String(), "data.full_prompt").Exists())
		for _, id := range []int{expired.ID, expired.ID + 1} {
			response := call(http.MethodGet, fmt.Sprintf("%s/%d", base, id), browser.AccessToken, "")
			assert.Equal(t, http.StatusNotFound, response.Code)
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
		}
		assert.Equal(t, http.StatusBadRequest, call(http.MethodGet, base+"/0", browser.AccessToken, "").Code)
	})
	operation := service.VerificationOperation{Scope: service.VerificationScopePromptAuditInput, Context: []byte(fmt.Sprintf(`{"audit_id":%d}`, auditID))}
	code, err := totp.GenerateCode(twoFA.Secret, time.Now())
	require.NoError(t, err)
	proof, err := service.VerifySecurityInput(identity, service.VerificationInput{Method: service.VerificationMethodTwoFA, Scope: operation.Scope, Context: operation.Context, Code: code})
	require.NoError(t, err)
	for _, denied := range []struct{ path, session, proof, code string }{
		{readPath, browser.AccessToken, "", "SECURITY_PROOF_REQUIRED"},
		{fmt.Sprintf("%s/%d/full_prompt", base, auditID+1), browser.AccessToken, proof.ProofToken, "SECURITY_PROOF_CONTEXT_MISMATCH"},
		{readPath, other.AccessToken, proof.ProofToken, "SECURITY_PROOF_INVALID"},
	} {
		response := call(http.MethodPost, denied.path, denied.session, denied.proof)
		assert.Equal(t, http.StatusForbidden, response.Code)
		assert.Equal(t, denied.code, gjson.Get(response.Body.String(), "code").Str)
		assert.NotContains(t, response.Body.String(), inputText)
	}
	opened := call(http.MethodPost, readPath, browser.AccessToken, proof.ProofToken)
	require.Equal(t, http.StatusOK, opened.Code, opened.Body.String())
	assert.Equal(t, "no-store", opened.Header().Get("Cache-Control"))
	assert.Equal(t, inputText, gjson.Get(opened.Body.String(), "data.full_prompt").Str)
	replayed := call(http.MethodPost, readPath, browser.AccessToken, proof.ProofToken)
	assert.Equal(t, http.StatusForbidden, replayed.Code)
	assert.Equal(t, "SECURITY_PROOF_CONSUMED", gjson.Get(replayed.Body.String(), "code").Str)
	expiring := issueSecurityEnrollmentProof(t, identity, operation, service.VerificationMethodTwoFA)
	require.NoError(t, model.DB.Model(&model.AuthFlow{}).Where("purpose = ? AND session_id = ? AND consumed_at IS NULL", model.AuthFlowPurposeSecurityProof, identity.SessionID).
		Update("expires_at", time.Now().Add(-time.Minute)).Error)
	expired := call(http.MethodPost, readPath, browser.AccessToken, expiring)
	assert.Equal(t, http.StatusForbidden, expired.Code)
	assert.Equal(t, "SECURITY_PROOF_EXPIRED", gjson.Get(expired.Body.String(), "code").Str)
	var entry model.AuditLog
	require.NoError(t, model.LOG_DB.Where("action = ? AND success = ?", "request_plugin.audit_input_read", true).Take(&entry).Error)
	assert.Equal(t, root.Id, entry.UserId)
	saved, err := common.Marshal(entry)
	require.NoError(t, err)
	assert.NotContains(t, string(saved), inputText)
	assert.NotContains(t, string(saved), proof.ProofToken)
}
