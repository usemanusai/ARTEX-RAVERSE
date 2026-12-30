package audit

import (
	"regexp"
	"strings"
)

// maxAttrString bounds one attribute value so a giant tool result cannot bloat the
// audit table. The full result stays in the task's own transcript; this is a
// summary record.
const maxAttrString = 512

// sensitiveKey is a substring check on the lower-cased attribute name.
var sensitiveKey = []string{
	"authorization", "cookie", "password", "passwd", "secret", "token",
	"api_key", "apikey", "access_key", "private_key", "session_id", "credential",
	"dsn", "connection_string",
}

// valuePatterns catch secrets that appear in a non-obviously-named field, e.g.
// a command string that happens to contain a bearer token.
var valuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-[a-z0-9]{8,}`),
	regexp.MustCompile(`(?i)\bgh[pousr]_[a-z0-9]{8,}`),
	regexp.MustCompile(`(?i)postgres://[^\s@]+:[^\s@]+@`),
	regexp.MustCompile(`(?i)\b(?:password|passwd|secret|token)\s*[=:]\s*\S+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
}

// Redact returns a copy of attrs with secret-bearing keys removed and secret-like
// values masked. It never mutates the caller's map.
func Redact(attrs map[string]any) map[string]any {
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		if isSensitiveKey(k) {
			out[k] = "[redacted]"
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(k)
	for _, needle := range sensitiveKey {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func redactValue(v any) any {
	switch val := v.(type) {
	case string:
		return redactString(val)
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = redactString(s)
		}
		return out
	case map[string]any:
		return Redact(val)
	default:
		return v
	}
}

func redactString(s string) string {
	for _, re := range valuePatterns {
		s = re.ReplaceAllStringFunc(s, func(match string) string {
			// Keep the scheme word for readability, mask the rest.
			if i := strings.Index(match, " "); i > 0 {
				return match[:i+1] + "[redacted]"
			}
			return "[redacted]"
		})
	}
	if len(s) > maxAttrString {
		s = s[:maxAttrString] + "…[truncated]"
	}
	return s
}
