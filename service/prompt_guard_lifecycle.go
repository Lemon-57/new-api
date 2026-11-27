package service

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	promptGuardLocalQueueLimit     = 4096
	promptGuardAdmissionNotStarted = "admission_not_started"
	promptGuardAdmissionShutdown   = "admission_shutdown"
)

type promptGuardWorkerLifecycle struct {
	ctx         context.Context
	cancel      context.CancelFunc
	gate        sync.Mutex
	submissions *moderationQueue
	submitting  sync.WaitGroup
	workersDone chan struct{}
	done        chan struct{}
}

var activePromptGuardWorkers atomic.Pointer[promptGuardWorkerLifecycle]

func newPromptGuardWorkerLifecycle() *promptGuardWorkerLifecycle {
	ctx, cancel := context.WithCancel(context.Background())
	queue := newModerationQueue(8, promptGuardLocalQueueLimit)
	queue.background = ctx
	return &promptGuardWorkerLifecycle{
		ctx: ctx, cancel: cancel, submissions: queue, workersDone: make(chan struct{}), done: make(chan struct{}),
	}
}

func StartPromptGuardWorkers() func(context.Context) error {
	for {
		previous := activePromptGuardWorkers.Load()
		if previous != nil {
			select {
			case <-previous.done:
			default:
				return previous.stop
			}
		}
		workers := newPromptGuardWorkerLifecycle()
		if activePromptGuardWorkers.CompareAndSwap(previous, workers) {
			go runPromptGuardWorkers(workers.ctx, workers.workersDone, time.Second)
			return workers.stop
		}
		workers.cancel()
	}
}

func (workers *promptGuardWorkerLifecycle) beginSubmission() bool {
	workers.gate.Lock()
	defer workers.gate.Unlock()
	if workers.ctx.Err() != nil {
		return false
	}
	workers.submitting.Add(1)
	return true
}

func (workers *promptGuardWorkerLifecycle) enqueueSubmission(job moderationJob) bool {
	workers.gate.Lock()
	defer workers.gate.Unlock()
	return workers.ctx.Err() == nil && workers.submissions.enqueue(job, promptGuardLocalQueueLimit)
}

func (workers *promptGuardWorkerLifecycle) admissionFailure(fallback string) string {
	if workers.ctx.Err() != nil {
		return promptGuardAdmissionShutdown
	}
	return fallback
}

func (workers *promptGuardWorkerLifecycle) stop(shutdown context.Context) error {
	workers.gate.Lock()
	if workers.ctx.Err() == nil {
		workers.cancel()
		go func() {
			workers.submissions.discardPending()
			workers.submitting.Wait()
			<-workers.workersDone
			close(workers.done)
		}()
	}
	workers.gate.Unlock()
	select {
	case <-workers.done:
		return nil
	default:
	}
	select {
	case <-workers.done:
		return nil
	case <-shutdown.Done():
		trace := promptGuardTrace{}
		trace.log("prompt_audit.process_failed", promptGuardLogEvent{Status: "shutdown_timeout", ErrorCode: "worker_shutdown_timeout"})
		return shutdown.Err()
	}
}
