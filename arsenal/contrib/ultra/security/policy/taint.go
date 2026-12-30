package policy

import (
	"sync"
	"time"
)

// Taint records that a task has consumed content flagged as untrusted. Subsequent
// calls carry that fact, so a trap planted in one page cannot be cashed in by a
// later, otherwise innocuous-looking command.
type Taint struct {
	mu     sync.Mutex
	until  map[string]time.Time
	reason map[string]string
	limit  int
	ttl    time.Duration
}

// NewTaint returns a tracker. A zero ttl or limit falls back to defaults.
func NewTaint(ttl time.Duration, limit int) *Taint {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if limit <= 0 {
		limit = 64
	}
	return &Taint{until: map[string]time.Time{}, reason: map[string]string{}, ttl: ttl, limit: limit}
}

// Mark flags a task until ttl from now. An empty task id is ignored.
func (t *Taint) Mark(taskID, reason string) {
	if t == nil || taskID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.until) >= t.limit {
		for k, exp := range t.until {
			if exp.Before(now) {
				delete(t.until, k)
				delete(t.reason, k)
			}
		}
	}
	t.until[taskID] = now.Add(t.ttl)
	t.reason[taskID] = reason
}

// Active reports whether the task is currently tainted, and why.
func (t *Taint) Active(taskID string) (bool, string) {
	if t == nil || taskID == "" {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.until[taskID]
	if !ok {
		return false, ""
	}
	if exp.Before(time.Now()) {
		delete(t.until, taskID)
		delete(t.reason, taskID)
		return false, ""
	}
	return true, t.reason[taskID]
}

// Clear removes a task's taint (used when a human approves the task to continue).
func (t *Taint) Clear(taskID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.until, taskID)
	delete(t.reason, taskID)
}
