package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The pool is demand-driven: one worker per ready intent, and a configured cap
// is the only thing that holds it back.
func TestWorkerDispatchCount(t *testing.T) {
	for _, tc := range []struct {
		name                string
		ready, running, cap int
		want                int
	}{
		{"no cap, nothing ready", 0, 0, 0, 0},
		{"no cap, three ready", 3, 0, 0, 3},
		{"no cap, one already running", 3, 1, 0, 2},
		{"no cap, more running than ready", 1, 2, 0, 0},
		{"cap below ready", 10, 0, 4, 4},
		{"cap above ready", 2, 0, 8, 2},
		{"cap already reached", 10, 4, 4, 0},
		{"cap exceeded", 10, 6, 4, 0},
		{"cap of one", 5, 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := workerDispatchCount(tc.ready, tc.running, tc.cap); got != tc.want {
				t.Errorf("workerDispatchCount(%d, %d, %d) = %d, want %d", tc.ready, tc.running, tc.cap, got, tc.want)
			}
		})
	}
}

// Worker names stay work#1..work#N and are reused, so a long task does not grow
// an unbounded set of worker names in the activity trail.
func TestWorkerSlotsReuseTheLowestFreeIndex(t *testing.T) {
	s := &workerSlots{used: map[int]bool{}}
	a, b, c := s.acquire(), s.acquire(), s.acquire()
	if a != 1 || b != 2 || c != 3 {
		t.Fatalf("acquire = %d, %d, %d, want 1, 2, 3", a, b, c)
	}
	s.release(b)
	if got := s.acquire(); got != 2 {
		t.Errorf("after releasing 2, acquire = %d, want 2", got)
	}
	s.release(a)
	s.release(c)
	s.release(2)
	if got := s.acquire(); got != 1 {
		t.Errorf("after releasing everything, acquire = %d, want 1", got)
	}
}

// The supervisor dispatches nothing while the task is paused, being deleted or
// settling. None of those branches needs a database.
func TestWorkerDispatchBlockedOnTaskControls(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "9"}
	if e.workerDispatchBlocked(task) {
		t.Fatal("a fresh task is blocked")
	}
	e.paused.Store(task.ID, true)
	if !e.workerDispatchBlocked(task) {
		t.Error("a paused task is not blocked")
	}
	e.paused.Delete(task.ID)
	e.deleting.Store(task.ID, true)
	if !e.workerDispatchBlocked(task) {
		t.Error("a deleting task is not blocked")
	}
	e.deleting.Delete(task.ID)
	e.markSettling(task.ID)
	if !e.workerDispatchBlocked(task) {
		t.Error("a settling task is not blocked")
	}
}

// The worker cap is a setting: unset means no cap, and a negative value is
// refused.
func TestWorkersSettingDefaultsToNoCap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	// The suite shares one database, so another test may have saved a value.
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key='workers'`); err != nil {
		t.Fatalf("clear the workers setting: %v", err)
	}
	if got := m.Workers(); got != 0 {
		t.Errorf("unset workers = %d, want 0 (no cap)", got)
	}
	if err := m.SetWorkers(0); err != nil {
		t.Fatalf("SetWorkers(0): %v", err)
	}
	if got := m.Workers(); got != 0 {
		t.Errorf("workers after SetWorkers(0) = %d, want 0", got)
	}
	if err := m.SetWorkers(6); err != nil {
		t.Fatalf("SetWorkers(6): %v", err)
	}
	if got := m.Workers(); got != 6 {
		t.Errorf("workers after SetWorkers(6) = %d, want 6", got)
	}
	if err := m.SetWorkers(-1); err == nil {
		t.Error("SetWorkers(-1) was accepted")
	}
	if got := m.Workers(); got != 6 {
		t.Errorf("a refused value changed the setting to %d", got)
	}
}

// A supervisor that is cancelled stops without spawning.
func TestWorkerSupervisorStopsOnCancel(t *testing.T) {
	e := NewEngine(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rt := &taskRuntime{ctx: ctx}
	done := make(chan struct{})
	go func() {
		e.workerSupervisor(ctx, &Task{ID: "3"}, rt, 0)
		close(done)
	}()
	<-done
}
