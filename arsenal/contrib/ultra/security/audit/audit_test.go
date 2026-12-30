package audit

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRedactRemovesSecrets(t *testing.T) {
	in := map[string]any{
		"authorization": "Bearer sk-live-abcdefghijk",
		"command":       "curl -H 'Authorization: Bearer abcdefghijkl' https://x.example",
		"dsn":           "postgres://user:hunter2@db/prod",
		"note":          "password=hunter2",
		"plain":         "nmap -sV 10.0.0.1",
	}
	out := Redact(in)
	if out["authorization"] != "[redacted]" || out["dsn"] != "[redacted]" {
		t.Fatalf("sensitive keys not redacted: %+v", out)
	}
	if strings.Contains(out["command"].(string), "abcdefghijkl") {
		t.Fatalf("bearer token leaked in command: %q", out["command"])
	}
	if strings.Contains(out["note"].(string), "hunter2") {
		t.Fatalf("password leaked: %q", out["note"])
	}
	if out["plain"] != "nmap -sV 10.0.0.1" {
		t.Fatalf("benign value changed: %q", out["plain"])
	}
}

func TestRedactDoesNotMutateInput(t *testing.T) {
	in := map[string]any{"token": "abc"}
	_ = Redact(in)
	if in["token"] != "abc" {
		t.Fatal("Redact mutated the caller's map")
	}
}

func TestRedactTruncatesLongValues(t *testing.T) {
	long := strings.Repeat("a", maxAttrString+100)
	out := Redact(map[string]any{"result": long})
	s := out["result"].(string)
	if len(s) <= maxAttrString || !strings.HasSuffix(s, "[truncated]") {
		t.Fatalf("long value not truncated (len=%d)", len(s))
	}
}

func TestNormalizeFillsDefaults(t *testing.T) {
	ev := &Event{Type: TypeToolRequested}
	Normalize(ev)
	if ev.TraceID == "" || len(ev.TraceID) != 32 {
		t.Fatalf("trace id=%q", ev.TraceID)
	}
	if ev.SpanID == "" || len(ev.SpanID) != 16 {
		t.Fatalf("span id=%q", ev.SpanID)
	}
	if ev.Timestamp.Location() != time.UTC {
		t.Fatalf("timestamp not UTC: %v", ev.Timestamp.Location())
	}
	if ev.Severity != SeverityInfo {
		t.Fatalf("severity=%q", ev.Severity)
	}
}

func TestHashEventIsDeterministicAndChained(t *testing.T) {
	ev := &Event{
		TraceID: "t", SpanID: "s", Type: TypeToolAllowed, Severity: SeverityInfo,
		Timestamp:  time.Unix(0, 0).UTC(),
		Attributes: map[string]any{"a": "1", "b": "2"},
	}
	h1 := HashEvent("", ev)
	// Re-ordering insertion order must not change the hash (json sorts map keys).
	ev2 := *ev
	ev2.Attributes = map[string]any{"b": "2", "a": "1"}
	if h2 := HashEvent("", &ev2); h1 != h2 {
		t.Fatalf("hash depends on map order: %s vs %s", h1, h2)
	}
	if h3 := HashEvent("prev", ev); h3 == h1 {
		t.Fatal("chain does not affect the hash")
	}
	ev.Attributes["a"] = "tampered"
	if h4 := HashEvent("", ev); h4 == h1 {
		t.Fatal("attribute change does not change the hash")
	}
}

func TestEventTypeVocabulary(t *testing.T) {
	if !TypeToolBlocked.Valid() || !TypeModelCall.Valid() {
		t.Fatal("known types rejected")
	}
	if EventType("made.up").Valid() {
		t.Fatal("unknown type accepted")
	}
}

// memStore is a minimal Store so the recorder can be tested without a database.
type memStore struct {
	mu     sync.Mutex
	events []*Event
	delay  time.Duration
	fail   bool
}

func (m *memStore) AppendSecurityEvent(_ context.Context, ev *Event) (int64, error) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return 0, context.DeadlineExceeded
	}
	ev.ID = int64(len(m.events) + 1)
	m.events = append(m.events, ev)
	return ev.ID, nil
}

func (m *memStore) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

func TestRecorderWritesAndCountsDrops(t *testing.T) {
	store := &memStore{delay: 2 * time.Millisecond}
	rec := NewRecorder(store, 2)
	defer rec.Close()

	ctx := context.Background()
	for i := 0; i < 20; i++ {
		rec.Emit(ctx, &Event{Type: TypeToolRequested, Severity: SeverityInfo})
	}
	// Critical events bypass the queue and must always be written.
	if err := rec.EmitSync(ctx, &Event{Type: TypeToolBlocked, Severity: SeverityCritical}); err != nil {
		t.Fatal(err)
	}
	if err := rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	st := rec.Stats()
	if st.Dropped == 0 {
		t.Fatalf("expected drops with a tiny queue, stats=%+v", st)
	}
	if st.Written == 0 {
		t.Fatalf("nothing written, stats=%+v", st)
	}
	if store.count() != int(st.Written) {
		t.Fatalf("store=%d written=%d", store.count(), st.Written)
	}
}

func TestRecorderCountsPersistenceFailures(t *testing.T) {
	rec := NewRecorder(&memStore{fail: true}, 4)
	defer rec.Close()
	if err := rec.EmitSync(context.Background(), &Event{Type: TypeToolBlocked}); err == nil {
		t.Fatal("expected the store error to propagate")
	}
	if rec.Stats().Failed == 0 {
		t.Fatal("failure not counted")
	}
}
