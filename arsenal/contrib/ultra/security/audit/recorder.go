package audit

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// Stats makes collection health observable. The task book forbids silently
// dropping critical events, so drops are counted and exposed rather than hidden.
type Stats struct {
	Enqueued int64 `json:"enqueued"`
	Written  int64 `json:"written"`
	Failed   int64 `json:"failed"`
	Dropped  int64 `json:"dropped"`
}

// Recorder buffers normal events and writes them from a single goroutine. A
// security-critical event bypasses the queue and is written synchronously, so a
// blocked call cannot vanish because the queue was full.
type Recorder struct {
	store Store
	ch    chan queueItem

	enqueued, written, failed, dropped atomic.Int64
	closed                             chan struct{}
	wg                                 sync.WaitGroup
	closeOnce                          sync.Once
	droppedLogged                      atomic.Bool
}

// queueItem is either an event to persist or a flush barrier (ev == nil).
type queueItem struct {
	ev   *Event
	done chan struct{}
}

// NewRecorder starts a writer goroutine. capacity bounds queued normal events.
func NewRecorder(store Store, capacity int) *Recorder {
	if capacity <= 0 {
		capacity = 1024
	}
	r := &Recorder{store: store, ch: make(chan queueItem, capacity), closed: make(chan struct{})}
	r.wg.Add(1)
	go r.loop()
	return r
}

func (r *Recorder) loop() {
	defer r.wg.Done()
	for {
		select {
		case item, ok := <-r.ch:
			if !ok {
				return
			}
			if item.ev == nil {
				// Flush barrier: everything enqueued before it is already written,
				// because this goroutine processes the queue in order.
				close(item.done)
				continue
			}
			r.write(item.ev)
		case <-r.closed:
			// Drain what is already queued before exiting so a clean shutdown does
			// not lose the tail of the timeline.
			for {
				select {
				case item := <-r.ch:
					if item.ev != nil {
						r.write(item.ev)
					} else if item.done != nil {
						close(item.done)
					}
				default:
					return
				}
			}
		}
	}
}

func (r *Recorder) write(ev *Event) {
	// A per-write timeout keeps a wedged database from stalling the writer forever.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := r.store.AppendSecurityEvent(ctx, ev); err != nil {
		r.failed.Add(1)
		log.Printf("[audit] failed to persist %s event: %v", ev.Type, err)
		return
	}
	r.written.Add(1)
}

// Emit queues a normal event. If the queue is full the event is dropped and
// counted. Critical events are written synchronously instead.
func (r *Recorder) Emit(ctx context.Context, ev *Event) {
	if r == nil || ev == nil {
		return
	}
	if ev.TraceID == "" {
		ev.TraceID = TraceFrom(ctx)
	}
	Normalize(ev)
	if ev.Severity == SeverityCritical {
		_ = r.EmitSync(ctx, ev)
		return
	}
	r.enqueued.Add(1)
	select {
	case r.ch <- queueItem{ev: ev}:
	default:
		r.dropped.Add(1)
		if r.droppedLogged.CompareAndSwap(false, true) {
			log.Printf("[audit] event queue full; dropping non-critical events (each drop is counted)")
		}
	}
}

// EmitSync writes an event on the caller's goroutine and returns the error.
func (r *Recorder) EmitSync(ctx context.Context, ev *Event) error {
	if r == nil || ev == nil {
		return nil
	}
	if ev.TraceID == "" {
		ev.TraceID = TraceFrom(ctx)
	}
	Normalize(ev)
	_, err := r.store.AppendSecurityEvent(ctx, ev)
	if err != nil {
		r.failed.Add(1)
		return err
	}
	r.written.Add(1)
	return nil
}

// Flush blocks until every queued event has been written.
func (r *Recorder) Flush(ctx context.Context) error {
	if r == nil {
		return nil
	}
	done := make(chan struct{})
	select {
	case r.ch <- queueItem{done: done}:
	case <-ctx.Done():
		return ctx.Err()
	case <-r.closed:
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		return context.DeadlineExceeded
	}
}

// Close stops the writer, draining the queue first.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		close(r.closed)
		r.wg.Wait()
	})
}

// Stats returns a snapshot of collection counters.
func (r *Recorder) Stats() Stats {
	if r == nil {
		return Stats{}
	}
	return Stats{
		Enqueued: r.enqueued.Load(),
		Written:  r.written.Load(),
		Failed:   r.failed.Load(),
		Dropped:  r.dropped.Load(),
	}
}
