package policy

import "strings"

// secretEnvNames are the environment variables that must never reach a shell
// subprocess that runs on behalf of the agent. Everything here is either a
// credential, a database URL that may embed one, or a platform-internal key.
var secretEnvNames = map[string]bool{
	"ANTHROPIC_API_KEY":              true,
	"OPENAI_API_KEY":                 true,
	"ARTEX_PG_DSN":                   true,
	"ARTEX_ADMIN_PASSWORD":           true,
	"ARTEX_SETUP_TOKEN":              true,
	"AWS_ACCESS_KEY_ID":              true,
	"AWS_SECRET_ACCESS_KEY":          true,
	"AWS_SESSION_TOKEN":              true,
	"GITHUB_TOKEN":                   true,
	"GH_TOKEN":                       true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"AZURE_CLIENT_SECRET":            true,
	"NPM_TOKEN":                      true,
	"DOCKER_AUTH_CONFIG":             true,
}

// secretNameLooksSensitive catches project-specific secrets without needing an
// exhaustive list: anything ending in _KEY, _TOKEN, _SECRET or _PASSWORD.
func secretNameLooksSensitive(name string) bool {
	u := strings.ToUpper(name)
	for _, suffix := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIALS"} {
		if strings.HasSuffix(u, suffix) {
			return true
		}
	}
	return false
}

// IsSecretEnvName reports whether an environment variable name must be stripped
// before handing the process environment to a tool subprocess.
func IsSecretEnvName(name string) bool {
	return secretEnvNames[strings.ToUpper(name)] || secretNameLooksSensitive(name)
}

// SecretEnvNamesIn returns the names from env (as "KEY=VALUE" entries) that
// IsSecretEnvName flags. Used to decide whether a command that dumps the
// environment would actually leak something.
func SecretEnvNamesIn(env []string) []string {
	out := make([]string, 0, 4)
	for _, kv := range env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		name := kv[:i]
		if IsSecretEnvName(name) {
			out = append(out, name)
		}
	}
	return out
}
