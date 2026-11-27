package service

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/go-redis/redis/v8"
	"github.com/tidwall/gjson"
)

const (
	promptGuardJobLifetime         = 30 * time.Minute
	promptGuardJobLease            = 90 * time.Second
	promptGuardLeaseRenewal        = 25 * time.Second
	promptGuardStagingTimeout      = 2 * time.Minute
	maxPromptGuardAdmission        = 4096
	promptGuardInstanceScopePrefix = "scope:"
)

var promptGuardWake = make(chan struct{}, 1)

func wakePromptGuardWorkers() {
	select {
	case promptGuardWake <- struct{}{}:
	default:
	}
}

func promptGuardCipher(purpose string) (cipher.AEAD, error) {
	if len(common.CryptoSecret) < 16 {
		return nil, errors.New("prompt guard requires a shared encryption key")
	}
	mac := hmac.New(sha256.New, []byte(common.CryptoSecret))
	_, _ = mac.Write([]byte("new-api/prompt-guard/v1/" + purpose))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func promptGuardPayloadKey(ref model.PromptGuardJobRef) string {
	return "new-api:prompt-guard:sql-payload:" + strconv.FormatInt(ref.ID, 10) + ":" + ref.EventKey
}

type promptGuardAdmission struct {
	Group        string   `json:"group"`
	Model        string   `json:"model,omitempty"`
	ChannelID    int      `json:"channel_id,omitempty"`
	Destinations []string `json:"destinations"`
}

func promptGuardDestination(node promptGuardEndpoint) string {
	target := node.CompletionTarget()
	if target == nil {
		return ""
	}
	node.SetDefaults()
	digest := sha256.Sum256([]byte(target.String() + "\x00" + node.Model))
	return hex.EncodeToString(digest[:])
}

func promptGuardAdmissionKey(ref model.PromptGuardJobRef) string {
	return promptGuardPayloadKey(ref) + ":admission"
}

func readPromptGuardAdmission(ctx context.Context, client *redis.Client, ref model.PromptGuardJobRef) (promptGuardAdmission, bool) {
	key := promptGuardAdmissionKey(ref)
	sealed, err := client.GetRange(ctx, key, 0, maxPromptGuardAdmission).Bytes()
	if err != nil {
		return promptGuardAdmission{}, true
	}
	if len(sealed) == 0 || len(sealed) > maxPromptGuardAdmission {
		return promptGuardAdmission{}, false
	}
	secret, err := promptGuardCipher("sql-payload")
	if err != nil {
		return promptGuardAdmission{}, false
	}
	data, err := secret.Open(nil, nil, sealed, []byte(key))
	var admission promptGuardAdmission
	if err != nil || common.Unmarshal(data, &admission) != nil || len(admission.Destinations) == 0 {
		return promptGuardAdmission{}, false
	}
	return admission, false
}

func readPromptGuardPayload(ctx context.Context, client *redis.Client, ref model.PromptGuardJobRef) ([]string, bool, error) {
	key := promptGuardPayloadKey(ref)
	sealed, err := client.Get(ctx, key).Bytes()
	if err != nil {
		return nil, !errors.Is(err, redis.Nil), err
	}
	if len(sealed) > model.MaxPromptGuardPayloadBytes {
		return nil, false, errors.New("prompt guard payload exceeded byte limit")
	}
	secret, err := promptGuardCipher("sql-payload")
	if err != nil {
		return nil, false, err
	}
	data, err := secret.Open(nil, nil, sealed, []byte(key))
	if err != nil {
		return nil, false, err
	}
	var parts []string
	if err := common.UnmarshalNoCopy(data, &parts); err != nil || len(parts) == 0 {
		return nil, false, errors.New("invalid prompt guard payload")
	}
	return parts, false, nil
}

func RemovePromptGuardPayloads(ctx context.Context, refs []model.PromptGuardJobRef) {
	removePromptGuardPayloads(ctx, common.ModerationRedisClient(), refs)
}

func removePromptGuardPayloads(ctx context.Context, client *redis.Client, refs []model.PromptGuardJobRef) {
	if len(refs) == 0 || client == nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	for start := 0; start < len(refs) && cleanup.Err() == nil; start += 200 {
		keys := make([]string, 0, 2*min(200, len(refs)-start))
		for _, ref := range refs[start:min(start+200, len(refs))] {
			keys = append(keys, promptGuardPayloadKey(ref), promptGuardAdmissionKey(ref))
		}
		if err := client.Del(cleanup, keys...).Err(); err != nil {
			trace := promptGuardTrace{JobID: refs[start].ID}
			trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "payload_delete_deferred", ErrorCode: "payload_delete_failed"})
			return
		}
	}
}

func (audit *ModerationAudit) promptGuardJob() model.PromptGuardJob {
	event := audit.storageEvent()
	configHash := hex.EncodeToString(audit.settingsHash[:])
	if audit.guardAdmission != nil && event.InstanceID != model.SitePromptGuardInstanceID {
		configHash = promptGuardInstanceScopePrefix + configHash[len(promptGuardInstanceScopePrefix):]
	}
	return model.PromptGuardJob{
		EventKey: event.EventKey, InstanceID: event.InstanceID, InstanceName: event.InstanceName, RequestID: event.RequestID, UserID: event.UserID,
		APIKeyID: event.APIKeyID, APIKeyName: event.APIKeyName, GroupName: event.GroupName, Endpoint: event.Endpoint, Model: event.Model, Stage: event.Stage, Mode: event.Mode,
		PromptHash: event.PromptHash, InputExcerpt: event.InputExcerpt, ConfigVersion: event.GuardConfigVersion, ConfigHash: configHash,
		CreatedAt: event.CreatedAt, RetainUntil: event.ExpiresAt, PromptGuardRequestMetadata: event.PromptGuardRequestMetadata,
	}
}

func encodePromptGuardPayload(ctx context.Context, text promptGuardText, capacity, overhead int) ([]byte, string) {
	remaining := capacity - overhead - (3*len(text.parts) + 1)
	data := append(make([]byte, 0, capacity), '[')
	for index, part := range text.parts {
		if index > 0 {
			data = append(data, ',')
		}
		data = append(data, '"')
		byteCount := 0
		for chunk := range promptGuardChunks(text.parts[index:index+1], 4096) {
			if ctx.Err() != nil {
				return nil, "snapshot_invalid"
			}
			byteCount += len(chunk)
			escaped, err := common.Marshal(chunk)
			if err != nil || len(escaped) < 2 {
				return nil, "snapshot_invalid"
			}
			body := escaped[1 : len(escaped)-1]
			if len(body) > remaining {
				return nil, "oversize"
			}
			data = append(data, body...)
			remaining -= len(body)
		}
		if byteCount != part.bytes {
			return nil, "snapshot_invalid"
		}
		data = append(data, '"')
	}
	return append(data, ']'), ""
}

func (audit *ModerationAudit) dropPromptGuardSubmission(code string) {
	if audit.paused() {
		return
	}
	trace := audit.promptGuardTrace()
	trace.enqueueDropped(code, promptGuardQueueCapacity(audit.options.QueueLimit))
	if code != promptGuardAdmissionShutdown && code != promptGuardAdmissionNotStarted {
		audit.Skip(code)
	}
}

func (audit *ModerationAudit) promptGuardSubmissionCurrent() bool {
	if audit.paused() {
		return false
	}
	if !promptGuardSettingsCurrent(audit.event.InstanceID, audit.settingsHash) {
		audit.event.InputExcerpt, audit.event.PromptHash = "", ""
		trace := audit.promptGuardTrace()
		trace.log("prompt_audit.enqueue_skipped", promptGuardLogEvent{Status: "skipped", ErrorKind: "settings_changed"})
		audit.Skip("settings_changed")
		return false
	}
	return true
}

func (audit *ModerationAudit) enqueueDurablePromptGuard(workers *promptGuardWorkerLifecycle, input PromptGuardInput, client *redis.Client) {
	if audit.paused() {
		return
	}
	if !workers.beginSubmission() {
		audit.dropPromptGuardSubmission(promptGuardAdmissionShutdown)
		return
	}
	queued := false
	defer func() {
		if !queued {
			workers.submitting.Done()
		}
	}()
	weight := len(input.Body) + len(input.Path) + len(input.Format) + audit.options.retainedBytes() + maxPromptGuardAdmission + 1024
	if weight > maxModerationLargePayloadBytes {
		audit.dropPromptGuardSubmission(workers.admissionFailure("oversize"))
		return
	}
	memory := moderationLargePayloadBudget
	if !memory.TryAcquire(int64(weight)) {
		workers.submissions.recordDrop()
		audit.dropPromptGuardSubmission(workers.admissionFailure("queue_full"))
		return
	}
	release := func() { memory.Release(int64(weight)) }
	snapshot := PromptGuardInput{Format: input.Format, Path: input.Path, Form: input.Form, Body: bytes.Clone(input.Body)}
	queued = workers.enqueueSubmission(moderationJob{
		instance: audit.event.InstanceID, workers: 2, bytes: weight,
		onFinish: workers.submitting.Done,
		onDiscard: func() {
			defer workers.submitting.Done()
			release()
			audit.dropPromptGuardSubmission(promptGuardAdmissionShutdown)
		},
		run: func(ctx context.Context) {
			defer release()
			if ctx.Err() != nil {
				audit.dropPromptGuardSubmission(promptGuardAdmissionShutdown)
				return
			}
			if !audit.promptGuardSubmissionCurrent() {
				return
			}
			if audit.riskControl != nil {
				var stop func()
				ctx, stop = WithModerationRiskControl(ctx, audit.riskControl)
				defer stop()
			}
			ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			text, complete := planPromptGuardInput(ctx, snapshot, false)
			if !complete || ctx.Err() != nil {
				audit.dropPromptGuardSubmission(workers.admissionFailure("snapshot_invalid"))
				return
			}
			if len(text.parts) == 0 {
				trace := audit.promptGuardTrace()
				trace.log("prompt_audit.enqueue_skipped", promptGuardLogEvent{Status: "skipped", ErrorKind: "no_prompt_text"})
				return
			}
			_, audit.event.GuardPromptLength = text.length()
			audit.event.GuardMessageCount = text.messageCount
			audit.publishPromptGuardSnapshot(ctx, workers, client, text)
		},
	})
	if !queued {
		release()
		audit.dropPromptGuardSubmission(workers.admissionFailure("queue_full"))
	}
}

func (audit *ModerationAudit) publishPromptGuardSnapshot(ctx context.Context, workers *promptGuardWorkerLifecycle, client *redis.Client, text promptGuardText) {
	secret, err := promptGuardCipher("sql-payload")
	if err != nil {
		workers.submissions.recordError()
		audit.dropPromptGuardSubmission(workers.admissionFailure("payload_store_failed"))
		return
	}
	var admission []byte
	admissionBytes := 0
	if audit.guardAdmission != nil {
		admission, err = common.Marshal(audit.guardAdmission)
		admissionBytes = len(admission) + secret.Overhead()
		if err != nil || admissionBytes > maxPromptGuardAdmission {
			audit.dropPromptGuardSubmission("snapshot_invalid")
			return
		}
	}
	framing := 3*len(text.parts) + 1 + secret.Overhead()
	payloadLimit := model.MaxPromptGuardPayloadBytes - admissionBytes
	var rawBytes int
	for _, part := range text.parts {
		rawBytes += part.bytes
	}
	if rawBytes == 0 || rawBytes > payloadLimit-framing {
		audit.dropPromptGuardSubmission("oversize")
		return
	}
	capacity := min(payloadLimit, 6*rawBytes+framing)
	if capacity+admissionBytes > ModerationObservationMaxBytes {
		memory := moderationLargePayloadBudget
		if !memory.TryAcquire(int64(capacity + admissionBytes)) {
			audit.dropPromptGuardSubmission("queue_full")
			return
		}
		defer memory.Release(int64(capacity + admissionBytes))
	}
	data, failure := encodePromptGuardPayload(ctx, text, capacity, secret.Overhead())
	if failure != "" {
		audit.dropPromptGuardSubmission(workers.admissionFailure(failure))
		return
	}
	audit.capturePromptGuardInput(text)
	if !audit.promptGuardSubmissionCurrent() {
		return
	}
	trace := audit.promptGuardTrace()
	limit := promptGuardQueueCapacity(audit.options.QueueLimit)
	job := audit.promptGuardJob()
	now := time.Now()
	job.PayloadExpiresAt, job.PayloadBytes = now.Add(promptGuardJobLifetime).Unix(), len(data)+secret.Overhead()+admissionBytes
	admitted, err := model.AdmitPromptGuardJob(ctx, &job, limit, now)
	if errors.Is(err, model.ErrPromptGuardQueueFull) {
		audit.dropPromptGuardSubmission(workers.admissionFailure("queue_full"))
		return
	}
	if err != nil {
		code := workers.admissionFailure("job_admission_failed")
		if code != promptGuardAdmissionShutdown {
			workers.submissions.recordError()
		}
		audit.dropPromptGuardSubmission(code)
		return
	}
	if !admitted {
		return
	}
	trace.JobID = job.ID
	ref := job.Ref()
	if err = ctx.Err(); err == nil {
		key := promptGuardPayloadKey(ref)
		sealed := secret.Seal(data[:0], nil, data, []byte(key))
		ttl := time.Until(time.Unix(job.PayloadExpiresAt, 0))
		if admission == nil {
			err = client.Set(ctx, key, sealed, ttl).Err()
		} else {
			admissionKey := promptGuardAdmissionKey(ref)
			scope := secret.Seal(nil, nil, admission, []byte(admissionKey))
			_, err = client.TxPipelined(ctx, func(batch redis.Pipeliner) error {
				batch.Set(ctx, key, sealed, ttl)
				batch.Set(ctx, admissionKey, scope, ttl)
				return nil
			})
		}
	}
	code := "payload_store_failed"
	if err == nil {
		code = "job_publish_failed"
		if err = ctx.Err(); err == nil {
			err = model.PublishPromptGuardJob(ctx, ref, time.Now())
		}
	}
	if err != nil {
		code = workers.admissionFailure(code)
		if code != promptGuardAdmissionShutdown {
			workers.submissions.recordError()
		}
		failPromptGuardAdmission(ctx, client, ref, code)
		trace.enqueueDropped(code, limit)
		return
	}
	recordPromptGuardWorkerProgress(guardWorkPublished, "", "", 0)
	trace.log("prompt_audit.job_enqueued", promptGuardLogEvent{Status: "queued", QueueCapacity: limit})
	wakePromptGuardWorkers()
}

func (trace *promptGuardTrace) enqueueDropped(code string, capacity int) {
	recordPromptGuardWorkerProgress(guardWorkDropped, code, "admission", 0)
	trace.log("prompt_audit.enqueue_dropped", promptGuardLogEvent{Status: "dropped", ErrorCode: code, QueueCapacity: capacity})
}

func failPromptGuardAdmission(ctx context.Context, client *redis.Client, ref model.PromptGuardJobRef, code string) {
	mark, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	if err := model.FailStagingPromptGuardJob(mark, ref, code, time.Now()); err == nil {
		removePromptGuardPayloads(ctx, client, []model.PromptGuardJobRef{ref})
	}
}

func (audit *ModerationAudit) storeSynchronousPromptGuard(result PromptGuardResult, input string) {
	if audit.paused() {
		return
	}
	trace := audit.promptGuardTrace()
	if model.DB == nil {
		guardAuditMetrics.recordFailed.Add(1)
		trace.log("prompt_guard.result_record_failed", promptGuardLogEvent{Status: "failed", ErrorCode: "database_unavailable"})
		return
	}
	var event *model.ContentModerationAudit
	bytes := 2048
	if audit.setPromptGuardResult(result) {
		event = new(audit.storageEvent())
		retainPromptGuardAuditInput(event, input)
		bytes += len(event.FullPromptCiphertext)
	}
	job := audit.promptGuardJob()
	code := ""
	if result.Code == PromptGuardUnavailable || result.Code == PromptGuardInvalid {
		code = result.Code
	}
	accepted := moderationRecords.enqueue(moderationJob{instance: job.InstanceID, workers: 2, bytes: bytes, run: func(ctx context.Context) {
		if err := model.RecordSynchronousPromptGuardJob(ctx, &job, code, event, time.Now()); err != nil {
			guardAuditMetrics.recordFailed.Add(1)
			moderationRecords.recordError()
			trace.log("prompt_guard.result_record_failed", promptGuardLogEvent{Status: "failed", ErrorCode: "result_record_failed", Decision: result.logVerdict().Decision})
			return
		}
		if event != nil && event.ID > 0 {
			trace.JobID = job.ID
			trace.log("prompt_guard.result_recorded", promptGuardLogEvent{Status: "recorded", EventID: event.ID, Decision: event.Decision})
		}
	}}, 512)
	if !accepted {
		guardAuditMetrics.recordFailed.Add(1)
		trace.log("prompt_guard.result_record_failed", promptGuardLogEvent{Status: "dropped", ErrorCode: "record_queue_full", Decision: result.logVerdict().Decision})
	}
}

func runPromptGuardWorkers(ctx context.Context, done chan<- struct{}, pollInterval time.Duration) {
	defer close(done)
	defer guardWorkerHeartbeat.Store(0)
	var workers sync.WaitGroup
	defer workers.Wait()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	reclaim := time.NewTicker(time.Minute)
	defer reclaim.Stop()
	var lastPoll time.Time
	var deferredWake <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-reclaim.C:
			check, stop := context.WithTimeout(ctx, 2*time.Second)
			recovered, err := model.ReclaimPromptGuardJobs(check, now, promptGuardStagingTimeout)
			stop()
			var refs []model.PromptGuardJobRef
			retryReady := false
			for _, job := range recovered {
				trace := promptGuardTrace{JobID: job.Ref.ID}
				trace.log("prompt_audit.processing_reclaimed", promptGuardLogEvent{Status: string(job.State), ErrorCode: job.ErrorCode, PreviousState: string(job.PreviousState)})
				if job.State == model.PromptGuardJobFailed {
					refs = append(refs, job.Ref)
				} else if job.State == model.PromptGuardJobRetry {
					retryReady = true
				}
			}
			RemovePromptGuardPayloads(ctx, refs)
			if err != nil && ctx.Err() == nil {
				promptGuardObservations.recordError()
				recordPromptGuardWorkerProgress(guardWorkFault, "reclaim_failed", "scheduler", 0)
				trace := promptGuardTrace{}
				trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "reclaim_failed", ErrorCode: "reclaim_failed"})
			}
			if !retryReady {
				continue
			}
		case <-ticker.C:
		case <-promptGuardWake:
		case <-deferredWake:
			deferredWake = nil
		}
		now := time.Now()
		if delay := 100*time.Millisecond - now.Sub(lastPoll); delay > 0 {
			if deferredWake == nil {
				deferredWake = time.After(delay)
			}
			continue
		}
		deferredWake = nil
		lastPoll = now
		if schedulePromptGuardJobs(ctx, &workers, now) {
			guardWorkerHeartbeat.Store(now.Unix())
		}
	}
}

func schedulePromptGuardJobs(ctx context.Context, workers *sync.WaitGroup, now time.Time) bool {
	client := common.ModerationRedisClient()
	if client == nil {
		return false
	}
	activation := model.ActiveSitePromptGuardActivation()
	if activation.GuardControl.Err() != nil || activation.Degraded {
		return false
	}
	var instances []request_plugin_setting.Instance
	var ids []string
	for _, instance := range promptGuardRuntimeInstances(activation, request_plugin_setting.GetInstances()) {
		if !instance.Enabled || instance.Plugin != "content-moderation" {
			continue
		}
		mode := gjson.GetBytes(instance.Config, "promptGuardMode").Str
		if mode != "async_audit" && mode != "blocking" {
			continue
		}
		instances, ids = append(instances, instance), append(ids, instance.ID)
	}
	if ctx.Err() != nil {
		return false
	}
	if len(ids) == 0 {
		return true
	}
	probe, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	if active := activation.ConfigVersion; active > 0 {
		version, err := model.ReadRequestPluginConfigVersion(probe)
		if err != nil {
			if ctx.Err() == nil {
				recordPromptGuardWorkerProgress(guardWorkFault, "config_read_failed", "scheduler", 0)
			}
			return false
		}
		if version != active {
			return false
		}
	}
	due, err := model.DuePromptGuardJobs(probe, ids, now)
	if err != nil {
		promptGuardObservations.recordError()
		if ctx.Err() == nil {
			recordPromptGuardWorkerProgress(guardWorkFault, "queue_read_failed", "scheduler", 0)
		}
		return false
	}
	for _, instance := range instances {
		workerLimit := promptGuardWorkerLimit(int(gjson.GetBytes(instance.Config, "promptGuardWorkers").Int()))
		for range min(workerLimit, due[instance.ID]) {
			if ctx.Err() != nil {
				return false
			}
			workers.Add(1)
			claimed := false
			if !promptGuardObservations.tryStart(ctx, moderationJob{instance: instance.ID, workers: workerLimit,
				run: func(ctx context.Context) {
					claimed = processDurablePromptGuard(ctx, client, instance)
				},
				onFinish: func() {
					defer workers.Done()
					if claimed && ctx.Err() == nil {
						wakePromptGuardWorkers()
					}
				},
			}) {
				workers.Done()
				break
			}
		}
	}
	return true
}

func processDurablePromptGuard(ctx context.Context, client *redis.Client, instance request_plugin_setting.Instance) bool {
	activation := model.ActiveSitePromptGuardActivation()
	if activation.GuardControl.Err() != nil || activation.Degraded {
		return false
	}
	if instance.ID == model.SitePromptGuardInstanceID {
		if activation.Instance == nil || !activation.Instance.Enabled {
			return false
		}
		instance = *activation.Instance
	} else {
		current := activeModerationInstance(instance.ID)
		if activation.Configured || current == nil {
			return false
		}
		mode := gjson.GetBytes(current.Config, "promptGuardMode").Str
		if mode != "async_audit" && mode != "blocking" {
			return false
		}
		instance = *current
	}
	read, stop := context.WithTimeout(ctx, 2*time.Second)
	job, err := model.ClaimPromptGuardJob(read, instance.ID, time.Now(), promptGuardJobLease)
	stop()
	if err != nil {
		promptGuardObservations.recordError()
		if ctx.Err() == nil {
			recordPromptGuardWorkerProgress(guardWorkFault, "claim_job_failed", "scheduler", 0)
		}
		trace := promptGuardTrace{InstanceID: instance.ID}.sanitized()
		trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "claim_failed", ErrorCode: "claim_job_failed"})
		return false
	}
	if job == nil {
		return false
	}
	processPromptGuardClaim(ctx, client, instance, job, activation)
	return true
}

func processPromptGuardClaim(ctx context.Context, client *redis.Client, instance request_plugin_setting.Instance, job *model.PromptGuardJob, activation model.SitePromptGuardActivation) {
	guardActiveClaims.Add(1)
	defer guardActiveClaims.Add(-1)
	trace := promptGuardJobTrace(*job)
	trace.log("prompt_audit.started", promptGuardLogEvent{Status: "processing", QueueDelayMS: job.QueueDelayMS})
	work, stopWork := WithModerationRiskControl(ctx, activation.GuardControl)
	defer stopWork()
	defer func() {
		if recover() != nil {
			settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "worker_panic"})
		}
	}()
	if work.Err() != nil || moderationCheckPaused(work) {
		return
	}
	settingsHash := instance.ExecutionFingerprint()
	var config promptGuardConfig
	var options moderationAuditOptions
	if job.InstanceID != instance.ID || !promptGuardSettingsCurrent(instance.ID, settingsHash) ||
		common.Unmarshal(instance.Config, &config) != nil || common.Unmarshal(instance.Config, &options) != nil {
		settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "settings_changed"})
		return
	}
	site := instance.ID == model.SitePromptGuardInstanceID
	scoped := !site && strings.HasPrefix(job.ConfigHash, promptGuardInstanceScopePrefix)
	var channelScope *promptGuardAdmission
	if job.ConfigHash != hex.EncodeToString(settingsHash[:]) {
		if !site && !scoped {
			settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "settings_changed"})
			return
		}
		read, stop := context.WithTimeout(work, 2*time.Second)
		admission, retry := readPromptGuardAdmission(read, client, job.Ref())
		stop()
		if work.Err() != nil || moderationCheckPaused(work) {
			return
		}
		if retry {
			settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "payload_store_unavailable", retryable: true})
			return
		}
		authorized := len(admission.Destinations) > 0
		if site {
			authorized = authorized && (instance.Global || (admission.Group != "" && slices.Contains(instance.Groups, admission.Group)))
		} else {
			authorized = authorized && moderationInstanceIncludes(work, &instance, admission.Group, admission.Model, admission.ChannelID)
			if authorized && !instance.Global && (admission.Group == "" || !slices.Contains(instance.Groups, admission.Group)) {
				channelScope = &admission
			}
		}
		if !authorized {
			settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "settings_changed"})
			return
		}
		config.Endpoints = slices.DeleteFunc(config.Endpoints, func(node promptGuardEndpoint) bool {
			return (node.Enabled != nil && !*node.Enabled) || !slices.Contains(admission.Destinations, promptGuardDestination(node))
		})
		if len(config.Endpoints) == 0 {
			settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "settings_changed"})
			return
		}
	}
	if version := model.RequestPluginInstanceConfigVersion(instance); version > 0 {
		trace.ConfigVersion = version
	}
	options.RecordPass = config.RecordPass
	config.Mode, config.InstanceID = "async_audit", instance.ID
	read, stop := context.WithTimeout(work, 2*time.Second)
	parts, retry, err := readPromptGuardPayload(read, client, job.Ref())
	stop()
	if work.Err() != nil || moderationCheckPaused(work) {
		return
	}
	if err != nil {
		code := "payload_invalid"
		if errors.Is(err, redis.Nil) {
			code = "payload_missing"
		} else if retry {
			code = "payload_store_unavailable"
		}
		settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: code, retryable: retry})
		return
	}
	run, cancel := context.WithDeadline(work, time.Unix(job.PayloadExpiresAt, 0))
	renewed := make(chan error, 1)
	go func() {
		err := renewPromptGuardLease(run, job)
		if err != nil {
			cancel()
		}
		renewed <- err
	}()
	defer cancel()
	var dispatchLeaseErr error
	scopeCurrent := func(ctx context.Context) bool {
		return promptGuardSettingsCurrent(instance.ID, settingsHash) && (channelScope == nil ||
			moderationInstanceIncludes(ctx, &instance, channelScope.Group, channelScope.Model, channelScope.ChannelID))
	}
	text := promptGuardTextFromStrings(parts...)
	result := evaluatePromptGuardParts(run, config, text.parts, &trace, func(dispatch context.Context) string {
		if err := refreshPromptGuardLease(dispatch, job); err != nil {
			dispatchLeaseErr = err
			return promptGuardLeaseErrorCode(err)
		}
		if !scopeCurrent(dispatch) {
			return "settings_changed"
		}
		return ""
	})
	cancel()
	renewalErr := <-renewed
	if work.Err() != nil || moderationCheckPaused(work) {
		return
	}
	if renewalErr == nil {
		renewalErr = dispatchLeaseErr
	}
	if renewalErr != nil {
		code, status := promptGuardLeaseErrorCode(renewalErr), "lease_lost"
		if !errors.Is(renewalErr, model.ErrPromptGuardLeaseLost) {
			status = "lease_check_failed"
			promptGuardObservations.recordError()
		}
		recordPromptGuardWorkerProgress(guardWorkFailed, code, "lease", 0)
		trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: status, ErrorCode: code})
		return
	}
	if result.health.Status == "settings_changed" || !scopeCurrent(work) {
		settlePromptGuardJob(work, job, nil, promptGuardJobFailure{code: "settings_changed"})
		return
	}
	if result.health.Status != "no_enabled_endpoint" {
		guardAuditMetrics.observe(result)
	}
	keepPreview := job.InputExcerpt != "" && ((!site && !scoped) || config.KeepExcerpt)
	audit := &ModerationAudit{options: options, observed: true, event: model.ContentModerationAudit{
		RequestID: job.RequestID, UserID: job.UserID, InstanceID: job.InstanceID, InstanceName: job.InstanceName, Model: job.Model,
		Engine: PromptGuardEngine, Stage: job.Stage, Mode: job.Mode, CreatedAt: job.CreatedAt,
		ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{APIKeyID: job.APIKeyID, APIKeyName: job.APIKeyName, GroupName: job.GroupName,
			Endpoint: job.Endpoint, GuardConfigVersion: trace.ConfigVersion, PromptHash: job.PromptHash},
	}}
	var event *model.ContentModerationAudit
	if audit.setPromptGuardResult(result) {
		var retained string
		if keepPreview || audit.event.Decision != model.ModerationAuditFailure {
			retained, _ = text.auditInput(nil)
		}
		if keepPreview {
			audit.event.InputExcerpt = redactedPromptGuardPreview(retained)
		}
		event = new(audit.storageEvent())
		event.EventKey = job.EventKey
		retainPromptGuardAuditInput(event, retained)
	}
	var failure promptGuardJobFailure
	if result.Code == PromptGuardUnavailable || result.Code == PromptGuardInvalid {
		failure = promptGuardJobFailure{code: result.Code, kind: result.health.Status, httpStatus: result.health.HTTPStatus, retryable: result.retryable}
	}
	settlePromptGuardJob(work, job, event, failure)
}

func refreshPromptGuardLease(ctx context.Context, job *model.PromptGuardJob) error {
	renew, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	return model.RefreshPromptGuardLease(renew, job, time.Now(), promptGuardJobLease)
}

func renewPromptGuardLease(ctx context.Context, job *model.PromptGuardJob) error {
	ticker := time.NewTicker(promptGuardLeaseRenewal)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := refreshPromptGuardLease(ctx, job); err != nil && ctx.Err() == nil {
				return err
			}
		}
	}
}

func promptGuardLeaseErrorCode(err error) string {
	if errors.Is(err, model.ErrPromptGuardLeaseLost) {
		return "processing_lease_lost"
	}
	return "processing_lease_refresh_failed"
}

type promptGuardJobFailure struct {
	code, kind string
	httpStatus int
	retryable  bool
}

func settlePromptGuardJob(ctx context.Context, job *model.PromptGuardJob, event *model.ContentModerationAudit, failure promptGuardJobFailure) {
	if ctx.Err() != nil || moderationCheckPaused(ctx) {
		return
	}
	write, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	now := time.Now()
	trace := promptGuardJobTrace(*job)
	if failure.retryable && job.Attempts < model.MaxPromptGuardJobAttempts {
		backoff := 5 * time.Second
		if job.Attempts == 2 {
			backoff = 30 * time.Second
		}
		if next := now.Add(backoff); next.Unix() < job.PayloadExpiresAt {
			if err := model.RetryPromptGuardJob(write, job, failure.code, now, next); err != nil {
				trace.logJobWriteFailure(err)
			} else {
				recordPromptGuardWorkerProgress(guardWorkFailed, failure.code, failure.kind, failure.httpStatus)
				trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "retry", ErrorCode: failure.code, ErrorKind: failure.kind,
					HTTPStatus: failure.httpStatus, Retryable: new(true), NextAttemptAt: next.Unix(), QueueDelayMS: job.QueueDelayMS})
			}
			return
		}
	}
	if err := model.FinishPromptGuardJob(write, job, failure.code, event, now); err != nil {
		trace.logJobWriteFailure(err)
		return
	}
	if failure.code == "" {
		recordPromptGuardWorkerProgress(guardWorkCompleted, "", "", 0)
	} else {
		recordPromptGuardWorkerProgress(guardWorkFailed, failure.code, failure.kind, failure.httpStatus)
	}
	RemovePromptGuardPayloads(ctx, []model.PromptGuardJobRef{job.Ref()})
	fields := promptGuardLogEvent{Status: "done", QueueDelayMS: job.QueueDelayMS}
	if event != nil {
		fields.EventID, fields.Decision, fields.Action = event.ID, event.Decision, event.GuardAction
		fields.GuardEndpoint, fields.RiskLevel, fields.LatencyMS = event.GuardEndpoint, event.GuardRiskLevel, event.UpstreamLatencyMS
		fields.ChunkTotal = event.GuardChunkCount
	}
	if failure.code != "" {
		fields.Status, fields.ErrorCode, fields.Retryable = "failed", failure.code, new(false)
		fields.ErrorKind, fields.HTTPStatus = failure.kind, failure.httpStatus
		trace.log("prompt_audit.process_failed", fields)
		return
	}
	trace.log("prompt_audit.processed", fields)
	if event != nil && event.Decision != model.ModerationAuditPass {
		fields.Status = "recorded"
		trace.log("prompt_audit.finding_recorded", fields)
	}
}

func (trace *promptGuardTrace) logJobWriteFailure(err error) {
	if errors.Is(err, model.ErrPromptGuardLeaseLost) {
		recordPromptGuardWorkerProgress(guardWorkFailed, "processing_lease_lost", "lease", 0)
		trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "lease_lost", ErrorCode: "processing_lease_lost"})
		return
	}
	promptGuardObservations.recordError()
	recordPromptGuardWorkerProgress(guardWorkFailed, "job_state_write_failed", "storage", 0)
	trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "state_write_failed", ErrorCode: "job_state_write_failed"})
}
