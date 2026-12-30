package policy

import (
	"os"
	"strings"
)

// vault holds the secret values that were removed from the process environment.
// The application reads configuration through Lookup/LookupNonEmpty instead of
// os.Getenv, so the agent's shell subprocesses (which inherit os.Environ()) never
// see them.
var vault = map[string]string{}

// IsolateCredentials removes every secret-bearing variable from the process
// environment and remembers it. Call once, as early as possible in main.
//
// Why at process level: the agent's Bash tool inherits os.Environ() inside the
// norma SDK, and the SDK's env injection can only add or override entries, never
// delete one. Stripping the parent environment is therefore the only way to keep
// a target-induced `env` / `printenv` from dumping the LLM key or the DB DSN.
func IsolateCredentials() {
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		name, val := kv[:i], kv[i+1:]
		if !IsSecretEnvName(name) {
			continue
		}
		vault[strings.ToUpper(name)] = val
		_ = os.Unsetenv(name)
	}
}

// Lookup returns a secret by name, whether it is still in the environment or was
// moved into the vault by IsolateCredentials.
func Lookup(name string) (string, bool) {
	if v, ok := os.LookupEnv(name); ok {
		return v, true
	}
	v, ok := vault[strings.ToUpper(name)]
	return v, ok
}

// LookupNonEmpty is Lookup with an empty value treated as absent.
func LookupNonEmpty(name string) string {
	v, _ := Lookup(name)
	return strings.TrimSpace(v)
}
