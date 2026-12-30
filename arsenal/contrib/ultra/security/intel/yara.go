package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxYARABytes bounds one uploaded YARA file. Like Sigma, a rule that large is
// not something we keep in memory or in the review queue.
const MaxYARABytes = 1 << 20

var (
	yaraRuleStart = regexp.MustCompile(`(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s]+))?\{`)
	yaraMetaLine  = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"`)
	yaraImport    = regexp.MustCompile(`(?m)^\s*import\s+"([^"]+)"`)
)

// ParseYARA validates one YARA file and returns one normalized rule entry per
// rule declaration. The bodies are inventory/authoring artifacts: this product
// has no YARA engine, so an imported rule is never executed by the agent.
func ParseYARA(content []byte) ([]*Rule, error) {
	if len(content) == 0 {
		return nil, errors.New("empty YARA content")
	}
	if len(content) > MaxYARABytes {
		return nil, fmt.Errorf("YARA content exceeds %d bytes", MaxYARABytes)
	}
	if !utf8.Valid(content) {
		return nil, errors.New("YARA content is not valid UTF-8")
	}
	text := string(content)
	imports := yaraImport.FindAllString(text, -1)
	matches := yaraRuleStart.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return nil, errors.New("no YARA rule declaration found")
	}
	seen := map[string]int{}
	out := make([]*Rule, 0, len(matches))
	for _, m := range matches {
		name := text[m[2]:m[3]]
		tagText := ""
		if m[4] >= 0 {
			tagText = text[m[4]:m[5]]
		}
		ruleStart := m[0]
		bodyStart := m[1] - 1 // include the opening brace
		bodyEnd, err := matchingBrace(text, bodyStart)
		if err != nil {
			return nil, fmt.Errorf("YARA rule %q: %w", name, err)
		}
		ruleText := text[ruleStart : bodyEnd+1]
		body := text[bodyStart : bodyEnd+1]
		if !strings.Contains(body, "condition") {
			return nil, fmt.Errorf("YARA rule %q has no condition section", name)
		}
		meta := map[string]string{}
		for _, mm := range yaraMetaLine.FindAllStringSubmatch(body, -1) {
			meta[strings.ToLower(mm[1])] = strings.TrimSpace(mm[2])
		}
		severity := normalizeSeverity(firstNonEmpty(meta["severity"], meta["level"]))
		description := truncateRunes(strings.TrimSpace(meta["description"]), 4*MaxSigmaFieldRunes)
		tags := strings.Fields(tagText)
		if v := meta["tags"]; v != "" {
			tags = append(tags, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })...)
		}
		externalID := name
		if n := seen[name]; n > 0 {
			externalID = fmt.Sprintf("%s#%d", name, n+1)
		}
		seen[name]++
		content := ruleText
		if len(imports) > 0 {
			content = strings.Join(imports, "\n") + "\n\n" + body
		}
		out = append(out, &Rule{
			Format:      "yara",
			ExternalID:  externalID,
			Name:        name,
			Description: description,
			Severity:    severity,
			Tags:        tags,
			Logsource:   map[string]string{"product": "yara"},
			Content:     content,
			ContentHash: hashText(content),
		})
	}
	return out, nil
}

// matchingBrace finds the closing brace for the block that starts at open. It
// ignores braces inside quoted strings and //, /* */ comments.
func matchingBrace(s string, open int) (int, error) {
	depth := 0
	inString := false
	inLineComment := false
	inBlockComment := false
	for i := open; i < len(s); i++ {
		c := s[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inString {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			inLineComment = true
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			inBlockComment = true
		case c == '"':
			inString = true
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, errors.New("unbalanced braces")
}

func normalizeSeverity(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "informational", "info":
		return "info"
	case "low":
		return "low"
	case "high":
		return "high"
	case "critical":
		return "critical"
	default:
		return "medium"
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func hashText(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
