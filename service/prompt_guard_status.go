package service

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

var guardWorkerHeartbeat atomic.Int64
var guardActiveClaims atomic.Int64

var guardWorkerProgress struct {
	sync.Mutex
	value PromptGuardWorkerProgress
}

type PromptGuardWorkerProgress struct {
	EnqueuedTotal       uint64 `json:"enqueued_total"`
	DroppedTotal        uint64 `json:"dropped_total"`
	ProcessedTotal      uint64 `json:"processed_total"`
	FailedTotal         uint64 `json:"failed_total"`
	LastProcessedAt     int64  `json:"last_processed_at,omitempty"`
	LastErrorAt         int64  `json:"last_error_at,omitempty"`
	LastErrorCode       string `json:"last_error_code,omitempty"`
	LastErrorKind       string `json:"last_error_kind,omitempty"`
	LastErrorHTTPStatus int    `json:"last_error_http_status,omitempty"`
}

type promptGuardWorkerOutcome int

const (
	guardWorkPublished promptGuardWorkerOutcome = iota
	guardWorkDropped
	guardWorkCompleted
	guardWorkFailed
	guardWorkFault
)

func recordPromptGuardWorkerProgress(outcome promptGuardWorkerOutcome, code, kind string, status int) {
	guardWorkerProgress.Lock()
	defer guardWorkerProgress.Unlock()
	progress := &guardWorkerProgress.value
	switch outcome {
	case guardWorkPublished:
		progress.EnqueuedTotal++
	case guardWorkDropped:
		progress.DroppedTotal++
	case guardWorkCompleted:
		progress.ProcessedTotal++
		progress.LastProcessedAt = time.Now().Unix()
	case guardWorkFailed:
		progress.FailedTotal++
	}
	if code != "" {
		progress.LastErrorAt = time.Now().Unix()
		progress.LastErrorCode, progress.LastErrorKind, progress.LastErrorHTTPStatus = code, kind, status
	}
}

func promptGuardWorkerLimit(configured int) int {
	if configured <= 0 {
		return defaultModerationObservationWorkers
	}
	return min(configured, maxModerationObservationWorkers)
}

func promptGuardQueueCapacity(configured int) int {
	if configured <= 0 {
		return defaultModerationObservationQueueSize
	}
	return min(configured, maxModerationObservationQueueSize)
}

var guardSynchronousMetrics struct {
	active      atomic.Int64
	allowed     atomic.Uint64
	flagged     atomic.Uint64
	blocked     atomic.Uint64
	unavailable atomic.Uint64
	invalid     atomic.Uint64
	timeouts    atomic.Uint64
	failovers   atomic.Uint64
	bulkhead    atomic.Uint64
	duration    atomic.Uint64
}

type PromptGuardMetrics struct {
	Total        uint64 `json:"total"`
	Allowed      uint64 `json:"allowed"`
	Flagged      uint64 `json:"flagged"`
	Blocked      uint64 `json:"blocked"`
	Unavailable  uint64 `json:"unavailable"`
	Invalid      uint64 `json:"invalid"`
	Timeouts     uint64 `json:"timeouts"`
	Failovers    uint64 `json:"failovers"`
	BulkheadFull uint64 `json:"bulkhead_full"`
	RecordFailed uint64 `json:"record_failed"`
	LatencyCount uint64 `json:"latency_count"`
	LatencyAvgMS uint64 `json:"latency_avg_ms"`
	LatencyP50MS uint64 `json:"latency_p50_ms"`
	LatencyP95MS uint64 `json:"latency_p95_ms"`
	LatencyP99MS uint64 `json:"latency_p99_ms"`
	LatencyMaxMS uint64 `json:"latency_max_ms"`
}

type promptGuardMetricsAccumulator struct {
	mu           sync.Mutex
	counters     PromptGuardMetrics
	latencySum   uint64
	latencies    [2048]uint64
	next         int
	recordFailed atomic.Uint64
}

var guardAuditMetrics promptGuardMetricsAccumulator

func (metrics *promptGuardMetricsAccumulator) observe(result PromptGuardResult) {
	latency := uint64(max(0, result.DurationMS))
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.latencies[metrics.next] = latency
	metrics.next = (metrics.next + 1) % len(metrics.latencies)
	metrics.latencySum += latency
	counters := &metrics.counters
	counters.Total++
	counters.LatencyMaxMS = max(counters.LatencyMaxMS, latency)
	counters.Failovers += result.failovers
	counters.BulkheadFull += result.bulkheadHits
	switch {
	case result.Code == PromptGuardBlocked:
		counters.Blocked++
	case result.Code == PromptGuardInvalid:
		counters.Invalid++
	case result.Code == PromptGuardUnavailable:
		counters.Unavailable++
		if result.health.Status == "timeout" {
			counters.Timeouts++
		}
	case result.severity == promptGuardWarn:
		counters.Flagged++
	default:
		counters.Allowed++
	}
}

func (metrics *promptGuardMetricsAccumulator) snapshot() PromptGuardMetrics {
	metrics.mu.Lock()
	snapshot := metrics.counters
	snapshot.LatencyCount = snapshot.Total
	var latencies []uint64
	if snapshot.LatencyCount > 0 {
		snapshot.LatencyAvgMS = metrics.latencySum / snapshot.LatencyCount
		latencies = slices.Clone(metrics.latencies[:min(uint64(len(metrics.latencies)), snapshot.LatencyCount)])
	}
	metrics.mu.Unlock()
	snapshot.RecordFailed = metrics.recordFailed.Load()
	if len(latencies) > 0 {
		slices.Sort(latencies)
		last := len(latencies) - 1
		snapshot.LatencyP50MS, snapshot.LatencyP95MS, snapshot.LatencyP99MS = latencies[last*50/100], latencies[last*95/100], latencies[last*99/100]
	}
	return snapshot
}

type PromptGuardTelemetry struct {
	ConfigVersion int64              `json:"active_config_version"`
	WorkerActive  int64              `json:"worker_active"`
	HeartbeatAt   int64              `json:"heartbeat_at,omitempty"`
	Active        int64              `json:"active"`
	Allowed       uint64             `json:"allowed"`
	Flagged       uint64             `json:"flagged"`
	Blocked       uint64             `json:"blocked"`
	Unavailable   uint64             `json:"unavailable"`
	Invalid       uint64             `json:"invalid"`
	Timeouts      uint64             `json:"timeouts"`
	Failovers     uint64             `json:"failovers"`
	Bulkhead      uint64             `json:"bulkhead"`
	AvgLatencyMS  uint64             `json:"avg_latency_ms"`
	GuardMetrics  PromptGuardMetrics `json:"guard_metrics"`
	PromptGuardWorkerProgress
}

func ReadPromptGuardTelemetry(configVersion int64) PromptGuardTelemetry {
	status := PromptGuardTelemetry{
		ConfigVersion: configVersion, Active: guardSynchronousMetrics.active.Load(), WorkerActive: guardActiveClaims.Load(),
		HeartbeatAt: guardWorkerHeartbeat.Load(), GuardMetrics: guardAuditMetrics.snapshot(),
		Allowed: guardSynchronousMetrics.allowed.Load(), Flagged: guardSynchronousMetrics.flagged.Load(), Blocked: guardSynchronousMetrics.blocked.Load(),
		Unavailable: guardSynchronousMetrics.unavailable.Load(), Invalid: guardSynchronousMetrics.invalid.Load(), Timeouts: guardSynchronousMetrics.timeouts.Load(),
		Failovers: guardSynchronousMetrics.failovers.Load(), Bulkhead: guardSynchronousMetrics.bulkhead.Load(),
	}
	guardWorkerProgress.Lock()
	status.PromptGuardWorkerProgress = guardWorkerProgress.value
	guardWorkerProgress.Unlock()
	if checked := status.Allowed + status.Flagged + status.Blocked + status.Unavailable + status.Invalid; checked > 0 {
		status.AvgLatencyMS = guardSynchronousMetrics.duration.Load() / checked
	}
	return status
}

type PromptGuardRuntimeStatus struct {
	Status        string                      `json:"status"`
	EffectiveMode string                      `json:"effective_mode"`
	HealthReason  string                      `json:"health_reason,omitempty"`
	WorkerTotal   int                         `json:"worker_total"`
	QueueCapacity int                         `json:"queue_capacity"`
	Redis         string                      `json:"redis"`
	Database      string                      `json:"database"`
	Jobs          *model.PromptGuardJobCounts `json:"jobs,omitempty"`
	Outstanding   *int64                      `json:"outstanding,omitempty"`
	PromptGuardTelemetry
}

func PromptGuardRuntime(ctx context.Context, instances []request_plugin_setting.Instance) PromptGuardRuntimeStatus {
	activation := model.ActiveSitePromptGuardActivation()
	status := PromptGuardRuntimeStatus{
		Status: "off", EffectiveMode: "off", Redis: "not_required", Database: "unavailable",
		PromptGuardTelemetry: ReadPromptGuardTelemetry(activation.ConfigVersion),
	}
	needsRedis, endpointsReady := false, true
	riskControlEnabled := activation.GuardControl.Err() == nil
	for _, instance := range promptGuardRuntimeInstances(activation, instances) {
		if !riskControlEnabled || !instance.Enabled || instance.Plugin != "content-moderation" {
			continue
		}
		config := gjson.ParseBytes(instance.Config)
		mode := config.Get("promptGuardMode").Str
		switch mode {
		case "blocking":
			status.Status = "running"
			needsRedis = needsRedis || len(config.Get("auditOnlyRecordUsers").Array()) > 0
		case "async_audit":
			status.Status = "running"
			needsRedis = true
		default:
			continue
		}
		if status.EffectiveMode == "off" {
			status.EffectiveMode = mode
		} else if status.EffectiveMode != mode {
			status.EffectiveMode = "mixed"
		}
		status.WorkerTotal = min(maxModerationObservationWorkers, status.WorkerTotal+promptGuardWorkerLimit(int(config.Get("promptGuardWorkers").Int())))
		status.QueueCapacity = min(maxModerationObservationQueueSize, status.QueueCapacity+promptGuardQueueCapacity(int(config.Get("promptGuardQueueLimit").Int())))
		endpointsReady = endpointsReady && slices.ContainsFunc(PromptGuardEndpointHealth(instance), func(endpoint PromptGuardEndpointStatus) bool {
			return endpoint.Enabled && endpoint.Status == "ok"
		})
	}
	if model.DB != nil {
		probe, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		counts, err := model.CountPromptGuardJobs(probe)
		stop()
		if err == nil {
			status.Database, status.Jobs, status.Outstanding = "ok", &counts, new(counts.Active())
		}
	}
	if activation.Degraded {
		status.Status, status.EffectiveMode, status.HealthReason = "degraded", "blocking", "blocking_activation_degraded"
		return status
	}
	if status.Status != "off" {
		switch {
		case status.Database == "unavailable":
			status.Status, status.HealthReason = "degraded", "database_unavailable"
		case needsRedis && len(common.CryptoSecret) < 16:
			status.Status, status.HealthReason = "degraded", "payload_encryption_unavailable"
		case !endpointsReady:
			status.Status, status.HealthReason = "degraded", "no_healthy_endpoint"
		}
	}
	if !needsRedis {
		status.HeartbeatAt = 0
		return status
	}
	client := common.ModerationRedisClient()
	if client == nil {
		status.Status, status.Redis, status.HealthReason = "degraded", "unavailable", "payload_store_unavailable"
		return status
	}
	guardContext, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := client.Ping(guardContext).Err(); err != nil {
		status.Status, status.Redis, status.HealthReason = "degraded", "unavailable", "payload_store_unavailable"
		return status
	}
	status.Redis = "ok"
	if status.Status == "running" && (status.HeartbeatAt == 0 || time.Since(time.Unix(status.HeartbeatAt, 0)) > 15*time.Second) {
		status.Status, status.HealthReason = "stale", "worker_heartbeat_stale"
	}
	return status
}

func observeGuardSynchronousResult(result PromptGuardResult) {
	guardAuditMetrics.observe(result)
	guardSynchronousMetrics.duration.Add(uint64(result.DurationMS))
	switch result.Code {
	case PromptGuardBlocked:
		guardSynchronousMetrics.blocked.Add(1)
	case PromptGuardInvalid:
		guardSynchronousMetrics.invalid.Add(1)
	case PromptGuardUnavailable:
		guardSynchronousMetrics.unavailable.Add(1)
	default:
		if result.severity == promptGuardWarn {
			guardSynchronousMetrics.flagged.Add(1)
		} else {
			guardSynchronousMetrics.allowed.Add(1)
		}
	}
}
