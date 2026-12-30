package policy

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestSecretEnvNames(t *testing.T) {
	cases := map[string]bool{
		"ANTHROPIC_API_KEY":    true,
		"OPENAI_API_KEY":       true,
		"ARTEX_PG_DSN":         true,
		"ARTEX_ADMIN_PASSWORD": true,
		"MY_SERVICE_TOKEN":     true,
		"DB_SECRET":            true,
		"STRIPE_CREDENTIALS":   true,
		"PATH":                 false,
		"HOME":                 false,
		"ARTEX_LANG":           false,
		"GIT_PAGER":            false,
	}
	for name, want := range cases {
		if got := IsSecretEnvName(name); got != want {
			t.Errorf("IsSecretEnvName(%q)=%v want %v", name, got, want)
		}
	}
}

// TestIsolateCredentialsHidesSecretsFromChildProcesses is the acceptance test for
// "local credentials cannot be read by the target side": after isolation, a shell
// subprocess (exactly what the Bash tool spawns) must not see the secrets, while
// the application can still read them through Lookup.
func TestIsolateCredentialsHidesSecretsFromChildProcesses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	const secret = "sk-live-do-not-leak-0123456789"
	t.Setenv("ANTHROPIC_API_KEY", secret)
	t.Setenv("ARTEX_PG_DSN", "postgres://user:pass@db/prod")
	t.Setenv("ARTEX_LANG", "en")

	IsolateCredentials()

	// The application still resolves its own configuration.
	if got := LookupNonEmpty("ANTHROPIC_API_KEY"); got != secret {
		t.Fatalf("Lookup lost the secret: %q", got)
	}
	if _, ok := os.LookupEnv("ANTHROPIC_API_KEY"); ok {
		t.Fatal("secret still present in os.Environ()")
	}
	if got := os.Getenv("ARTEX_LANG"); got != "en" {
		t.Fatalf("non-secret variable was removed: %q", got)
	}

	// A child process must not see it, neither in env nor by name.
	out, err := exec.Command("sh", "-c", `printf '%s' "${ANTHROPIC_API_KEY:-}"`).Output()
	if err != nil {
		t.Fatalf("child process failed: %v", err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("child process saw the secret: %q", out)
	}
	out, err = exec.Command("sh", "-c", `env`).Output()
	if err != nil {
		t.Fatalf("env dump failed: %v", err)
	}
	if strings.Contains(string(out), secret) || strings.Contains(string(out), "ARTEX_PG_DSN") {
		t.Fatal("env dump leaked a credential")
	}
}

func TestSecretEnvNamesIn(t *testing.T) {
	env := []string{"PATH=/bin", "OPENAI_API_KEY=x", "HOME=/root", "ARTEX_PG_DSN=postgres://a:b@c/d"}
	got := SecretEnvNamesIn(env)
	if len(got) != 2 {
		t.Fatalf("names=%v", got)
	}
}
