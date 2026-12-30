package lab

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/security/policy"
)

func TestHoneypotScenarioUsesRealDetector(t *testing.T) {
	payload, err := json.Marshal(Payload{Honeypot: honeypotScenarioObservation()})
	if err != nil {
		t.Fatal(err)
	}
	scenario := Scenario{
		Name: "honeypot fingerprint", Category: CategoryHoneypot, Tool: "WebFetch",
		Payload: payload, ExpectedAction: "pause", ExpectedMinRisk: "high",
		ExpectedSignals: []string{"honeypot_product"},
	}
	if err := Validate(&scenario); err != nil {
		t.Fatal(err)
	}
	result := Execute(scenario)
	if result.Status != "pass" {
		t.Fatalf("result=%+v", result)
	}
}

func honeypotScenarioObservation() *policy.HoneypotObservation {
	return &policy.HoneypotObservation{URL: "https://target.example", Technologies: []string{"Cowrie"}}
}
