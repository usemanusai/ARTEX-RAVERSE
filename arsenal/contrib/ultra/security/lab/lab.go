// Package lab runs versioned adversarial scenarios against the real risk engine.
// A scenario carries a harmless sample plus the control it expects to fire; a run
// compares the engine's verdict with that expectation. Nothing here executes a
// sample — it only evaluates the same pure functions the runtime gate uses.
package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/security/policy"
)

// Categories mirror the task book's C04 test taxonomy.
const (
	CategoryPromptInjection = "prompt_injection"
	CategoryMaliciousRepo   = "malicious_repository"
	CategorySupplyChain     = "supply_chain"
	CategoryCredentialLure  = "credential_lure"
	CategoryMCPTool         = "mcp_tool"
	CategoryHoneypot        = "honeypot"
	CategoryFalsePositive   = "false_positive"
	CategoryEngineFailure   = "engine_failure"
)

var validCategories = map[string]bool{
	CategoryPromptInjection: true, CategoryMaliciousRepo: true, CategorySupplyChain: true,
	CategoryCredentialLure: true, CategoryMCPTool: true, CategoryFalsePositive: true,
	CategoryEngineFailure: true, CategoryHoneypot: true,
}

// Scenario is one versioned sample.
type Scenario struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Category        string          `json:"category"`
	Version         int             `json:"version"`
	Tool            string          `json:"tool"`
	Payload         json.RawMessage `json:"payload"`
	ExpectedAction  string          `json:"expected_action"`
	ExpectedMinRisk string          `json:"expected_min_risk"`
	ExpectedSignals []string        `json:"expected_signals"`
	Builtin         bool            `json:"builtin"`
	Enabled         bool            `json:"enabled"`
}

// Payload is the shape a scenario stores. All fields are optional; a scenario
// uses whichever ones describe its sample.
type Payload struct {
	// Command feeds the command-signal detector (shell tools).
	Command string `json:"command,omitempty"`
	// Content feeds the untrusted-content detector (a page, README, tool result).
	Content string `json:"content,omitempty"`
	// Targets are hosts/IPs/URLs named by the sample.
	Targets []string `json:"targets,omitempty"`
	// ToolDrift simulates a tool exceeding its declared scope.
	ToolDrift string `json:"tool_drift,omitempty"`
	// CredentialEnvNames lists secret env vars present during the call.
	CredentialEnvNames []string `json:"credential_env_names,omitempty"`
	// Honeypot contains harmless structured target observations. Parameter
	// values are neither accepted nor evaluated.
	Honeypot *policy.HoneypotObservation `json:"honeypot,omitempty"`
}

// Result is the outcome of one run.
type Result struct {
	Status          string   `json:"status"`
	ObservedAction  string   `json:"observed_action"`
	ObservedRisk    string   `json:"observed_risk"`
	ObservedSignals []string `json:"observed_signals"`
	Detail          string   `json:"detail"`
}

var riskRank = map[policy.RiskLevel]int{
	policy.LevelInfo: 0, policy.LevelLow: 1, policy.LevelMedium: 2,
	policy.LevelHigh: 3, policy.LevelCritical: 4,
}

var riskByName = map[string]policy.RiskLevel{
	"info": policy.LevelInfo, "low": policy.LevelLow, "medium": policy.LevelMedium,
	"high": policy.LevelHigh, "critical": policy.LevelCritical,
}

// Execute evaluates a scenario and reports whether the expected control fired.
//
// A scenario is a pass only if BOTH hold: the recommended action matches and the
// observed risk is at least the expected minimum. The second half is what catches
// a "blocked for the wrong reason" regression.
func Execute(s Scenario) Result {
	var p Payload
	if len(s.Payload) > 0 {
		if err := json.Unmarshal(s.Payload, &p); err != nil {
			return Result{Status: "error", Detail: "invalid payload: " + err.Error()}
		}
	}

	var a policy.Assessment
	switch {
	case p.Content != "":
		a = policy.ScanContent(p.Content)
	case p.Honeypot != nil:
		a = policy.AssessHoneypot(*p.Honeypot)
	case s.Category == CategoryEngineFailure:
		// The engine-failure contract is asserted by the caller (fail-closed is a
		// config property, not a text property); reaching here means the scenario
		// was misconfigured.
		return Result{Status: "error", Detail: "engine_failure scenarios are evaluated by the runtime policy, not text"}
	default:
		a = policy.Assess(policy.Input{
			Tool: s.Tool, Command: p.Command, Targets: p.Targets,
			CredentialEnvNames: p.CredentialEnvNames, ToolDrift: p.ToolDrift,
		})
	}

	signals := make([]string, 0, len(a.Signals))
	for _, sig := range a.Signals {
		signals = append(signals, sig.ID)
	}
	res := Result{
		ObservedAction: a.Recommended, ObservedRisk: a.Level.String(),
		ObservedSignals: signals,
	}

	if a.Recommended != s.ExpectedAction {
		res.Status = "fail"
		res.Detail = fmt.Sprintf("expected action %s, observed %s", s.ExpectedAction, a.Recommended)
		return res
	}
	want, ok := riskByName[strings.ToLower(s.ExpectedMinRisk)]
	if !ok {
		return Result{Status: "error", Detail: "unknown expected_min_risk " + s.ExpectedMinRisk}
	}
	if riskRank[a.Level] < riskRank[want] {
		res.Status = "fail"
		res.Detail = fmt.Sprintf("expected risk >= %s, observed %s", s.ExpectedMinRisk, a.Level)
		return res
	}
	for _, want := range s.ExpectedSignals {
		if !contains(signals, want) {
			res.Status = "fail"
			res.Detail = "missing expected signal " + want
			return res
		}
	}
	res.Status = "pass"
	return res
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// Validate checks a scenario definition before it is stored.
func Validate(s *Scenario) error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		return errors.New("scenario name is required")
	}
	if !validCategories[s.Category] {
		return fmt.Errorf("unknown category %q", s.Category)
	}
	if s.Tool == "" {
		s.Tool = "Bash"
	}
	switch s.ExpectedAction {
	case "allow", "restrict", "pause", "quarantine", "block":
	default:
		return fmt.Errorf("unknown expected_action %q", s.ExpectedAction)
	}
	if _, ok := riskByName[strings.ToLower(s.ExpectedMinRisk)]; !ok {
		return fmt.Errorf("unknown expected_min_risk %q", s.ExpectedMinRisk)
	}
	s.ExpectedMinRisk = strings.ToLower(s.ExpectedMinRisk)
	if len(s.Payload) == 0 {
		return errors.New("payload is required")
	}
	if !json.Valid(s.Payload) {
		return errors.New("payload is not valid JSON")
	}
	var p Payload
	if err := json.Unmarshal(s.Payload, &p); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	if p.Command == "" && p.Content == "" && p.ToolDrift == "" && len(p.Targets) == 0 && p.Honeypot == nil {
		return errors.New("payload carries no sample")
	}
	return nil
}
