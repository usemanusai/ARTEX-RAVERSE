package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// HashEvent computes the integrity hash for one event chained on prevHash.
//
// The hash covers the fields that carry meaning, not the storage ids, so the same
// event hashes the same way before and after insertion. Map keys are sorted by
// encoding/json, which makes the canonical form deterministic.
func HashEvent(prevHash string, ev *Event) string {
	payload := struct {
		Prev     string         `json:"prev"`
		TraceID  string         `json:"trace_id"`
		SpanID   string         `json:"span_id"`
		Parent   string         `json:"parent_span_id"`
		TaskID   string         `json:"task_id"`
		Agent    string         `json:"agent"`
		Type     EventType      `json:"event_type"`
		Severity Severity       `json:"severity"`
		TS       string         `json:"timestamp"`
		Attrs    map[string]any `json:"attributes"`
	}{
		Prev: prevHash, TraceID: ev.TraceID, SpanID: ev.SpanID, Parent: ev.ParentSpanID,
		TaskID: ev.TaskID, Agent: ev.Agent, Type: ev.Type, Severity: ev.Severity,
		TS:    ev.Timestamp.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
		Attrs: ev.Attributes,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		// Attributes are produced by this package's Redact, so this cannot
		// realistically fail; a hash of the empty payload would hide a bug, so
		// return a distinct marker instead.
		raw = []byte(`{"error":"marshal"}`)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
