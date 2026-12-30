package server

import (
	"context"
	"time"
)

// waitForWork and workerLoop are the upstream fixed-pool worker loop, kept as
// test helpers so the wake/claim tests that exercise it continue to compile
// against the supervisor-based engine. Production dispatch uses workerSupervisor.
func (e *Engine) waitForWork(ctx context.Context, store interface {
	NextIntentDue(time.Duration, time.Duration) (time.Duration, error)
}, began time.Time, wake <-chan struct{}) (done bool) {
	wait, _ := store.NextIntentDue(time.Since(began), e.idlePoll)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-wake:
	case <-timer.C:
	}
	return false
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if !e.IsDeleting(t.ID) && (e.IsPaused(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID))) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if e.budgetBlocksClaim(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		began, wake := time.Now(), t.Store.IntentWake()
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && e.waitForWork(ctx, t.Store, began, wake) {
			return
		}
	}
}

