// Package audit defines the unified behaviour-event schema and the append-only
// hash chain that makes it tamper-evident. It has no database dependency so the
// schema and redaction rules can be tested in isolation.
package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Severity mirrors the task book's five levels.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// EventType is the closed vocabulary of things we record. Keeping it closed
// means the timeline and the filters cannot drift apart silently.
type EventType string

const (
	TypeTaskStarted   EventType = "task.started"
	TypeTaskPaused    EventType = "task.paused"
	TypeTaskResumed   EventType = "task.resumed"
	TypeTaskStopped   EventType = "task.stopped"
	TypeToolRequested EventType = "tool.requested"
	TypeToolAllowed   EventType = "tool.allowed"
	TypeToolBlocked   EventType = "tool.blocked"
	TypeToolCompleted EventType = "tool.completed"
	TypeToolUntrusted EventType = "tool.untrusted"
	TypePolicyVerdict EventType = "policy.decision"
	TypeModelCall     EventType = "model.call"
)

// Valid reports whether t is part of the vocabulary.
func (t EventType) Valid() bool {
	switch t {
	case TypeTaskStarted, TypeTaskPaused, TypeTaskResumed, TypeTaskStopped,
		TypeToolRequested, TypeToolAllowed, TypeToolBlocked, TypeToolCompleted, TypeToolUntrusted,
		TypePolicyVerdict, TypeModelCall:
		return true
	}
	return false
}

// Event is one append-only record. TraceID + SpanID follow OpenTelemetry naming
// (32/16 hex characters); ParentSpanID is empty for a root span.
type Event struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	TaskID       string         `json:"task_id,omitempty"`
	Agent        string         `json:"agent,omitempty"`
	Type         EventType      `json:"event_type"`
	Severity     Severity       `json:"severity"`
	Timestamp    time.Time      `json:"timestamp"`
	Attributes   map[string]any `json:"attributes,omitempty"`

	// Filled in by the store when the event is appended.
	ID            int64  `json:"id,omitempty"`
	PrevHash      string `json:"prev_hash,omitempty"`
	IntegrityHash string `json:"integrity_hash,omitempty"`
}

// traceKey carries the trace id on a task's context.
type traceKey struct{}

// WithTrace returns a context carrying traceID.
func WithTrace(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceKey{}, traceID)
}

// TraceFrom returns the trace id attached to ctx ("" when absent).
func TraceFrom(ctx context.Context) string {
	v, _ := ctx.Value(traceKey{}).(string)
	return v
}

// NewTraceID returns a 32-hex-character trace id.
func NewTraceID() string { return randomHex(16) }

// NewSpanID returns a 16-hex-character span id.
func NewSpanID() string { return randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// A trace id is diagnostic, never a security boundary; fall back to a
		// timestamp-derived value rather than failing the call.
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))[:n*2]
	}
	return hex.EncodeToString(b)
}

// Normalize fills defaults so every stored event has a trace, span, UTC time and
// a valid severity. Invalid event types are rejected by the caller.
func Normalize(ev *Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	// PostgreSQL keeps microseconds, so hash the same precision it will store.
	// Without this, a nanosecond-precision timestamp hashes differently when the
	// chain is re-verified from the database and every chain would look broken.
	ev.Timestamp = ev.Timestamp.Truncate(time.Microsecond)
	if ev.TraceID == "" {
		ev.TraceID = NewTraceID()
	}
	if ev.SpanID == "" {
		ev.SpanID = NewSpanID()
	}
	if ev.Severity == "" {
		ev.Severity = SeverityInfo
	}
	if ev.Attributes != nil {
		ev.Attributes = Redact(ev.Attributes)
	}
}

// Store is the append-only sink. *db.DB implements it.
type Store interface {
	AppendSecurityEvent(ctx context.Context, ev *Event) (int64, error)
}
