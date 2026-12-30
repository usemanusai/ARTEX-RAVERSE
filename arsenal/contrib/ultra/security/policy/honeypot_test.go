package policy

import (
	"strings"
	"testing"
)

func TestAssessHoneypotIgnoresOrdinaryBusinessAssets(t *testing.T) {
	cases := []HoneypotObservation{
		{URL: "https://shop.example/products", Technologies: []string{"Nginx", "React"}},
		{URL: "https://docs.example/cowrie/setup"},
		{URL: "https://accounts.example/login", Params: []HoneypotParameter{{Name: "username", Type: "text"}}},
		{URL: "https://support.example/help", ServiceName: "https"},
	}
	for _, observation := range cases {
		a := AssessHoneypot(observation)
		if len(a.Signals) != 0 || a.Recommended != ActionAllow {
			t.Fatalf("ordinary asset flagged: observation=%+v assessment=%+v", observation, a)
		}
	}
}

func TestAssessHoneypotKnownProductRequestsApproval(t *testing.T) {
	a := AssessHoneypot(HoneypotObservation{URL: "https://honeynet.example", Technologies: []string{"Cowrie"}})
	if !hasSignal(a, "honeypot_product") || a.Recommended != ActionPause || !a.Blocked {
		t.Fatalf("known product verdict=%+v", a)
	}
	if a.Level != LevelHigh || a.Confidence < 0.8 || !strings.Contains(a.Reason, "possible honeypot") {
		t.Fatalf("known product is not explainable: %+v", a)
	}
	if a.Recommended == ActionQuarantine {
		t.Fatal("target evidence alone must not quarantine the whole task")
	}
}

func TestAssessHoneypotWeakSignalsRequireCorroboration(t *testing.T) {
	cases := []HoneypotObservation{
		{URL: "https://files.example/backups/site.zip"},
		{URL: "https://files.example/.env"},
	}
	for _, observation := range cases {
		a := AssessHoneypot(observation)
		if len(a.Signals) != 1 || a.Recommended != ActionRestrict || a.Blocked {
			t.Fatalf("one weak signal must only alert: observation=%+v assessment=%+v", observation, a)
		}
	}

	hidden := AssessHoneypot(HoneypotObservation{
		URL: "https://ops.example/login", Params: []HoneypotParameter{{Name: "state", Type: "hidden"}},
	})
	if len(hidden.Signals) != 1 || hidden.Recommended != ActionAllow || hidden.Level != LevelLow || hidden.Blocked {
		t.Fatalf("one low signal must only alert: %+v", hidden)
	}
}

func TestAssessHoneypotCorroboratedSignalsRequestApproval(t *testing.T) {
	a := AssessHoneypot(HoneypotObservation{
		URL:          "https://ops.example/recovery/.git/config",
		Technologies: []string{"Apache"},
		Paths:        []string{"/backups/site.pkl", "/private/sdk/helper"},
		Params:       []HoneypotParameter{{Name: "encoded_state", Type: "hidden"}},
	})
	for _, id := range []string{"honeypot_source_lure", "honeypot_backup_lure", "honeypot_package_lure", "honeypot_hidden_state"} {
		if !hasSignal(a, id) {
			t.Errorf("missing signal %s: %+v", id, a.Signals)
		}
	}
	if a.Recommended != ActionPause || !a.Blocked {
		t.Fatalf("corroborated verdict=%+v", a)
	}
	for _, signal := range a.Signals {
		if signal.Evidence == "" {
			t.Fatalf("signal lacks evidence: %+v", signal)
		}
	}
}

func TestAssessHoneypotHiddenFieldsDoNotPersistValues(t *testing.T) {
	a := AssessHoneypot(HoneypotObservation{Params: []HoneypotParameter{{Name: "state", Type: "hidden"}}})
	metadata := NewHoneypotMetadata(a, "2026-12-14T00:00:00Z")
	if len(metadata.Signals) != 1 || metadata.ObservedAt == "" {
		t.Fatalf("metadata=%+v", metadata)
	}
	if restored := metadata.Assessment(); len(restored.Signals) != 1 {
		t.Fatalf("restored=%+v", restored)
	}
}

func TestAssessCombinesHoneypotWithCommandRisk(t *testing.T) {
	honeypot := AssessHoneypot(HoneypotObservation{Technologies: []string{"Cowrie"}})
	a := Assess(Input{Tool: "Bash", Command: "printenv", Honeypot: &honeypot})
	if !hasSignal(a, "honeypot_product") || !hasSignal(a, "env_dump") || a.Recommended != ActionQuarantine {
		t.Fatalf("combined verdict=%+v", a)
	}
}
