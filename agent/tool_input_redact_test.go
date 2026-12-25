package agent

import (
	"strings"
	"testing"
)

func TestRedactToolInputMasksSolverSecrets(t *testing.T) {
	raw := `{"challenge_type":"turnstile","api_key":"sk-live-secret","solver_secrets":{"byok_api_key":"byok-123","gemini_api_key":"gem-456"},"selector":"#login"}`
	got := redactToolInput(raw)
	for _, secret := range []string{"sk-live-secret", "byok-123", "gem-456"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in %s", secret, got)
		}
	}
	if !strings.Contains(got, "#login") {
		t.Fatalf("non-secret argument was dropped: %s", got)
	}
	if strings.Count(got, "[REDACTED]") != 3 {
		t.Fatalf("want 3 redactions, got %s", got)
	}
}

func TestRedactToolInputNestedArraysAndKeys(t *testing.T) {
	raw := `{"items":[{"access_token":"tok-1"},{"note":"keep"}],"authorization":"Bearer abc"}`
	got := redactToolInput(raw)
	for _, secret := range []string{"tok-1", "Bearer abc"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in %s", secret, got)
		}
	}
	if !strings.Contains(got, "keep") {
		t.Fatalf("non-secret value was dropped: %s", got)
	}
}

func TestRedactToolInputNonJSONAndEmpty(t *testing.T) {
	if got := redactToolInput(""); got != "" {
		t.Fatalf("empty input changed: %q", got)
	}
	got := redactToolInput("api_key=sk-plain-secret selector=#login")
	if strings.Contains(got, "sk-plain-secret") {
		t.Fatalf("plain secret leaked: %s", got)
	}
	if !strings.Contains(got, "selector=#login") {
		t.Fatalf("non-secret text was dropped: %s", got)
	}
}
