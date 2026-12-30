package agent

import (
	"encoding/json"
	"strings"
)

// redactToolInput masks secret-shaped values in a tool call's arguments before
// they are persisted to the activity trail or the intercept context. A solver
// key passed as a tool argument (api_key, solver_secrets, ...) still reaches
// the MCP server, but it is never stored in PostgreSQL or rendered in the UI.
func redactToolInput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return redactPassiveText(raw)
	}
	if redactJSONSecrets(v) {
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
	}
	return raw
}

func redactJSONSecrets(v any) bool {
	changed := false
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if isSecretToolArg(k) {
				switch val.(type) {
				case map[string]any, []any:
					if redactJSONSecrets(val) {
						changed = true
					}
					continue
				}
				if val != nil {
					x[k] = "[REDACTED]"
					changed = true
				}
				continue
			}
			if redactJSONSecrets(val) {
				changed = true
			}
		}
	case []any:
		for _, item := range x {
			if redactJSONSecrets(item) {
				changed = true
			}
		}
	}
	return changed
}

func isSecretToolArg(key string) bool {
	n := strings.ToLower(strings.TrimSpace(key))
	n = strings.ReplaceAll(n, "-", "_")
	switch n {
	case "api_key", "apikey", "solver_secrets", "byok_api_key", "gemini_api_key",
		"token", "access_token", "refresh_token", "password", "passwd",
		"secret", "client_secret", "authorization", "cookie", "credentials", "credential":
		return true
	}
	return strings.HasSuffix(n, "_api_key") || strings.HasSuffix(n, "_secret") ||
		strings.HasSuffix(n, "_token") || strings.HasSuffix(n, "_password")
}
