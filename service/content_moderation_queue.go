package service

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
	"golang.org/x/sync/semaphore"
)

const (
	defaultModerationObservationWorkers   = request_plugin_setting.DefaultModerationWorkers
	maxModerationObservationWorkers       = request_plugin_setting.MaxModerationWorkers
	defaultModerationObservationQueueSize = request_plugin_setting.DefaultModerationQueueSize
	maxModerationObservationQueueSize     = request_plugin_setting.MaxModerationQueueSize
	maxModerationAuxiliaryWorkers         = 16
	maxModerationAuxiliaryQueueSize       = 1024
	maxModerationPendingBytes             = 16 << 20
	maxModerationLargePayloadBytes        = 32 << 20
	moderationWorkerLimitPollInterval     = time.Second
	moderationObservationWorkerTimeout    = 40 * time.Second
)

type moderationJob struct {
	instance    string
	workers     int
	workerLimit func() int
	bytes       int
	run         func(context.Context)
	onFinish    func()
	onDiscard   func()
}

type pendingModerationJob struct {
	job   moderationJob
	order uint64
}

type moderationQueue struct {
	background   context.Context
	mu           sync.Mutex
	maxActive    int
	maxPending   int
	active       map[string]int
	activeTotal  int
	pending      map[string][]pendingModerationJob
	pendingCount int
	pendingSize  int
	order        uint64
	dropped      uint64
	enqueued     uint64
	processed    uint64
	errors       uint64
	workerPoll   *time.Timer
}

type ModerationQueueStatus struct {
	Active    int    `json:"active"`
	Pending   int    `json:"pending"`
	Dropped   uint64 `json:"dropped"`
	Enqueued  uint64 `json:"enqueued"`
	Processed uint64 `json:"processed"`
	Errors    uint64 `json:"errors"`
}

type ModerationObservationStatus struct {
	Accepting     bool `json:"accepting"`
	WorkerLimit   int  `json:"worker_limit"`
	ActiveWorkers int  `json:"active_workers"`
	IdleWorkers   int  `json:"idle_workers"`
	Pending       int  `json:"pending"`
	QueueCapacity int  `json:"queue_capacity"`
}

func moderationObservationLimits(workers, pending int) (int, int) {
	if workers <= 0 {
		workers = defaultModerationObservationWorkers
	}
	if pending <= 0 {
		pending = defaultModerationObservationQueueSize
	}
	return min(workers, maxModerationObservationWorkers), min(pending, maxModerationObservationQueueSize)
}

func ModerationObservationStatuses(instances []request_plugin_setting.Instance, pluginAvailable bool) map[string]ModerationObservationStatus {
	statuses := make(map[string]ModerationObservationStatus)
	for _, instance := range instances {
		if instance.Plugin != "content-moderation" {
			continue
		}
		config := gjson.ParseBytes(instance.Config)
		workers, pending := moderationObservationLimits(int(config.Get("auditWorkers").Int()), int(config.Get("auditQueueLimit").Int()))
		statuses[instance.ID] = ModerationObservationStatus{WorkerLimit: workers, QueueCapacity: pending,
			Accepting: instance.Enabled && pluginAvailable && config.Get("auditMode").Str != "off"}
	}
	moderationObservations.fillObservationStatuses(statuses)
	return statuses
}

func (queue *moderationQueue) fillObservationStatuses(statuses map[string]ModerationObservationStatus) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	free := queue.maxActive - queue.activeTotal
	for id, status := range statuses {
		status.ActiveWorkers = queue.active[id]
		status.Pending = len(queue.pending[id])
		if status.Accepting {
			status.IdleWorkers = max(0, min(free, status.WorkerLimit-status.ActiveWorkers))
		}
		statuses[id] = status
	}
}

type ModerationSynchronousStatus struct {
	Active       int64  `json:"active"`
	Checked      uint64 `json:"checked"`
	Allowed      uint64 `json:"allowed"`
	Blocked      uint64 `json:"blocked"`
	Errors       uint64 `json:"errors"`
	AvgLatencyMS uint64 `json:"avg_latency_ms"`
}

type ModerationFailureSample struct {
	InstanceID string `json:"instance_id"`
	Stage      string `json:"stage"`
	Engine     string `json:"engine"`
	Class      string `json:"class"`
	HTTPStatus int    `json:"http_status,omitempty"`
	At         int64  `json:"at"`
}

type ModerationFailureStatus struct {
	Total uint64                   `json:"total"`
	Last  *ModerationFailureSample `json:"last,omitempty"`
}

var moderationFailures struct {
	sync.Mutex
	ModerationFailureStatus
}

func ModerationFailures() ModerationFailureStatus {
	moderationFailures.Lock()
	defer moderationFailures.Unlock()
	status := moderationFailures.ModerationFailureStatus
	if status.Last != nil {
		status.Last = new(*status.Last)
	}
	return status
}

func recordModerationFailure(sample ModerationFailureSample) {
	moderationFailures.Lock()
	defer moderationFailures.Unlock()
	sample.At = time.Now().UnixMilli()
	moderationFailures.Total++
	moderationFailures.Last = &sample
}

func RecordModerationPluginUnavailable(instanceID, engine string, synchronous bool) {
	if engine != "typesafe" {
		engine = "openai"
	}
	recordModerationFailure(ModerationFailureSample{InstanceID: auditClip(instanceID, 128), Stage: "ingress", Engine: engine, Class: "unavailable"})
	if synchronous {
		moderationSynchronous.errors.Add(1)
		moderationSynchronous.checked.Add(1)
	}
}

var moderationSynchronous struct {
	active    atomic.Int64
	checked   atomic.Uint64
	allowed   atomic.Uint64
	blocked   atomic.Uint64
	errors    atomic.Uint64
	latencyMS atomic.Uint64
}

func ModerationSynchronousChecks() ModerationSynchronousStatus {
	checked := moderationSynchronous.checked.Load()
	status := ModerationSynchronousStatus{Active: moderationSynchronous.active.Load(), Checked: checked,
		Allowed: moderationSynchronous.allowed.Load(), Blocked: moderationSynchronous.blocked.Load(), Errors: moderationSynchronous.errors.Load()}
	if checked > 0 {
		status.AvgLatencyMS = moderationSynchronous.latencyMS.Load() / checked
	}
	return status
}

func newModerationQueue(maxActive, maxPending int) *moderationQueue {
	return &moderationQueue{
		maxActive:  maxActive,
		maxPending: maxPending,
		active:     make(map[string]int),
		pending:    make(map[string][]pendingModerationJob),
	}
}

var (
	moderationObservations       = newModerationQueue(maxModerationObservationWorkers, maxModerationObservationQueueSize)
	promptGuardObservations      = newModerationQueue(maxModerationObservationWorkers, maxModerationObservationQueueSize)
	moderationRecords            = newModerationQueue(maxModerationAuxiliaryWorkers, maxModerationAuxiliaryQueueSize)
	moderationNotifications      = newModerationQueue(maxModerationAuxiliaryWorkers, maxModerationAuxiliaryQueueSize)
	moderationLargePayloadBudget = semaphore.NewWeighted(maxModerationLargePayloadBytes)
)

func enqueueContentModerationWork(instanceID string, options moderationAuditOptions, retainedBytes int, run func(context.Context, int64)) bool {
	workers, limit := moderationObservationLimits(options.Workers, options.QueueLimit)
	enqueuedAt := time.Now()
	return moderationObservations.enqueue(moderationJob{instance: instanceID, workers: workers, bytes: retainedBytes, workerLimit: func() int {
		instance := activeModerationInstance(instanceID)
		if instance == nil {
			return workers
		}
		current, _ := moderationObservationLimits(int(gjson.GetBytes(instance.Config, "auditWorkers").Int()), 0)
		return current
	}, run: func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, moderationObservationWorkerTimeout)
		defer cancel()
		run(ctx, time.Since(enqueuedAt).Milliseconds())
	}}, limit)
}

func (queue *moderationQueue) enqueue(job moderationJob, limit int) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	pending := queue.pending[job.instance]
	if len(pending) == 0 && queue.canRun(job) {
		queue.enqueued++
		queue.start(job, nil)
		return true
	}
	if queue.pendingCount >= queue.maxPending || len(pending) >= limit || queue.pendingSize+job.bytes > maxModerationPendingBytes {
		queue.dropped++
		return false
	}
	queue.order++
	queue.enqueued++
	queue.pending[job.instance] = append(pending, pendingModerationJob{job: job, order: queue.order})
	queue.pendingCount++
	queue.pendingSize += job.bytes
	if job.workerLimit != nil {
		queue.scheduleWorkerPoll()
	}
	return true
}

func (queue *moderationQueue) canRun(job moderationJob) bool {
	if queue.activeTotal >= queue.maxActive {
		return false
	}
	workers := job.workers
	if job.workerLimit != nil {
		workers = job.workerLimit()
	}
	return queue.active[job.instance] < workers
}

func (queue *moderationQueue) start(job moderationJob, parent context.Context) {
	queue.activeTotal++
	queue.active[job.instance]++
	go func() {
		if job.onFinish != nil {
			defer job.onFinish()
		}
		defer queue.finish(job.instance)
		defer func() {
			if recover() != nil {
				queue.recordError()
				logger.LogWarn(context.Background(), common.LogText("content moderation background task failed"))
			}
		}()
		ctx := parent
		if ctx == nil {
			ctx = queue.background
		}
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
		}
		job.run(ctx)
	}()
}

func (queue *moderationQueue) finish(instance string) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	queue.activeTotal--
	queue.processed++
	queue.active[instance]--
	if queue.active[instance] == 0 {
		delete(queue.active, instance)
	}
	queue.dispatchPending()
}

func (queue *moderationQueue) scheduleWorkerPoll() {
	if queue.workerPoll == nil && queue.activeTotal < queue.maxActive {
		queue.workerPoll = time.AfterFunc(moderationWorkerLimitPollInterval, func() {
			queue.mu.Lock()
			defer queue.mu.Unlock()
			queue.workerPoll = nil
			queue.dispatchPending()
		})
	}
}

func (queue *moderationQueue) dispatchPending() {
	for queue.activeTotal < queue.maxActive && queue.pendingCount > 0 {
		var next pendingModerationJob
		var dynamicLimits bool
		for _, pending := range queue.pending {
			head := pending[0]
			dynamicLimits = dynamicLimits || head.job.workerLimit != nil
			if (next.order == 0 || head.order < next.order) && queue.canRun(head.job) {
				next = head
			}
		}
		if next.order == 0 {
			if dynamicLimits {
				queue.scheduleWorkerPoll()
			}
			return
		}
		pending := queue.pending[next.job.instance]
		if len(pending) == 1 {
			delete(queue.pending, next.job.instance)
		} else {
			pending[0] = pendingModerationJob{}
			queue.pending[next.job.instance] = pending[1:]
		}
		queue.pendingCount--
		queue.pendingSize -= next.job.bytes
		queue.start(next.job, nil)
	}
}

func (queue *moderationQueue) discardPending() {
	queue.mu.Lock()
	pending := queue.pending
	queue.pending = make(map[string][]pendingModerationJob)
	queue.dropped += uint64(queue.pendingCount)
	queue.pendingCount, queue.pendingSize = 0, 0
	if queue.workerPoll != nil {
		queue.workerPoll.Stop()
		queue.workerPoll = nil
	}
	queue.mu.Unlock()
	for _, jobs := range pending {
		for index := range jobs {
			discard := jobs[index].job.onDiscard
			jobs[index] = pendingModerationJob{}
			if discard != nil {
				discard()
			}
		}
	}
}

func (queue *moderationQueue) status() ModerationQueueStatus {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	return ModerationQueueStatus{Active: queue.activeTotal, Pending: queue.pendingCount, Dropped: queue.dropped, Enqueued: queue.enqueued, Processed: queue.processed, Errors: queue.errors}
}

func (queue *moderationQueue) recordError() {
	queue.mu.Lock()
	queue.errors++
	queue.mu.Unlock()
}

func (queue *moderationQueue) recordDrop() {
	queue.mu.Lock()
	queue.dropped++
	queue.mu.Unlock()
}

func (queue *moderationQueue) tryStart(ctx context.Context, job moderationJob) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if !queue.canRun(job) {
		return false
	}
	queue.enqueued++
	queue.start(job, ctx)
	return true
}

func ModerationQueueStatuses() map[string]ModerationQueueStatus {
	return map[string]ModerationQueueStatus{"observations": moderationObservations.status(), "prompt_guard": promptGuardObservations.status(), "records": moderationRecords.status(), "notifications": moderationNotifications.status()}
}
