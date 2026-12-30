// Package intel normalizes third-party detection content. Everything entering
// this package is untrusted data: it is parsed and validated once at the
// boundary, and the typed result is what the rest of the system uses.
package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// MaxSigmaBytes bounds one uploaded rule. Sigma documents are text; anything
// this large is not a rule we want to keep in memory or in the database.
const MaxSigmaBytes = 256 << 10

// MaxSigmaFieldRunes bounds free-text metadata so a hostile rule cannot blow up
// the UI or the audit trail.
const MaxSigmaFieldRunes = 512

// Severity values follow Sigma's level vocabulary. Unknown levels are rejected
// rather than silently mapped, so a typo cannot downgrade a rule's severity.
var sigmaSeverities = map[string]string{
	"informational": "info",
	"info":          "info",
	"low":           "low",
	"medium":        "medium",
	"high":          "high",
	"critical":      "critical",
}

// Rule is the normalized form of a Sigma document. It carries only fields the
// rule registry actually uses; the raw document is preserved separately as a
// version blob.
type Rule struct {
	Format      string
	ExternalID  string
	Name        string
	Description string
	Severity    string
	Tags        []string
	Logsource   map[string]string
	Detection   map[string]any
	Content     string
	ContentHash string
}

// sigmaDocument is the subset of the Sigma schema this parser understands.
// Detection is kept as a raw map because condition expressions are open-ended;
// only its top-level shape is validated here.
type sigmaDocument struct {
	Title       string            `yaml:"title"`
	ID          string            `yaml:"id"`
	Status      string            `yaml:"status"`
	Description string            `yaml:"description"`
	Level       string            `yaml:"level"`
	Tags        []string          `yaml:"tags"`
	Logsource   map[string]string `yaml:"logsource"`
	Detection   map[string]any    `yaml:"detection"`
}

// ParseSigma validates and normalizes one Sigma document. It returns a
// descriptive error for content that must stay in quarantine; callers are
// expected to persist that error alongside the rejected content.
func ParseSigma(content []byte) (*Rule, error) {
	if len(content) == 0 {
		return nil, errors.New("empty rule content")
	}
	if len(content) > MaxSigmaBytes {
		return nil, fmt.Errorf("rule content exceeds %d bytes", MaxSigmaBytes)
	}
	if !utf8.Valid(content) {
		return nil, errors.New("rule content is not valid UTF-8")
	}

	var doc sigmaDocument
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}

	title := strings.TrimSpace(doc.Title)
	if title == "" {
		return nil, errors.New("missing required field: title")
	}
	if utf8.RuneCountInString(title) > MaxSigmaFieldRunes {
		return nil, fmt.Errorf("title exceeds %d characters", MaxSigmaFieldRunes)
	}

	externalID := strings.TrimSpace(doc.ID)
	if externalID == "" {
		return nil, errors.New("missing required field: id")
	}
	if utf8.RuneCountInString(externalID) > MaxSigmaFieldRunes {
		return nil, fmt.Errorf("id exceeds %d characters", MaxSigmaFieldRunes)
	}

	if len(doc.Logsource) == 0 {
		return nil, errors.New("missing required field: logsource")
	}
	logsource := make(map[string]string, len(doc.Logsource))
	for k, v := range doc.Logsource {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		logsource[k] = v
	}
	if len(logsource) == 0 {
		return nil, errors.New("logsource has no usable values")
	}

	condition, err := validateDetection(doc.Detection)
	if err != nil {
		return nil, err
	}
	doc.Detection["condition"] = condition

	severity := strings.ToLower(strings.TrimSpace(doc.Level))
	if severity == "" {
		severity = "medium"
	}
	normalizedSeverity, ok := sigmaSeverities[severity]
	if !ok {
		return nil, fmt.Errorf("unknown level %q", doc.Level)
	}

	description := strings.TrimSpace(doc.Description)
	if utf8.RuneCountInString(description) > 4*MaxSigmaFieldRunes {
		description = string([]rune(description)[:4*MaxSigmaFieldRunes])
	}

	tags := make([]string, 0, len(doc.Tags))
	for _, tag := range doc.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		if utf8.RuneCountInString(tag) > MaxSigmaFieldRunes {
			return nil, fmt.Errorf("tag exceeds %d characters", MaxSigmaFieldRunes)
		}
		tags = append(tags, tag)
	}

	sum := sha256.Sum256(content)
	return &Rule{
		Format:      "sigma",
		ExternalID:  externalID,
		Name:        title,
		Description: description,
		Severity:    normalizedSeverity,
		Tags:        tags,
		Logsource:   logsource,
		Detection:   doc.Detection,
		Content:     string(content),
		ContentHash: hex.EncodeToString(sum[:]),
	}, nil
}

// validateDetection checks the shape a rule needs to be executable and returns
// the normalized condition expression. Selections are opaque to us; only the
// presence of a condition and at least one non-empty selection is enforced.
func validateDetection(detection map[string]any) (string, error) {
	if len(detection) == 0 {
		return "", errors.New("missing required field: detection")
	}

	rawCondition, ok := detection["condition"]
	if !ok {
		return "", errors.New("detection is missing condition")
	}
	condition, ok := rawCondition.(string)
	if !ok {
		return "", errors.New("detection condition must be a string")
	}
	condition = strings.TrimSpace(condition)
	if condition == "" {
		return "", errors.New("detection condition is empty")
	}
	if utf8.RuneCountInString(condition) > MaxSigmaFieldRunes {
		return "", fmt.Errorf("detection condition exceeds %d characters", MaxSigmaFieldRunes)
	}

	selections := 0
	for key, value := range detection {
		if key == "condition" || key == "timeframe" {
			continue
		}
		if !hasSelectionContent(value) {
			continue
		}
		selections++
	}
	if selections == 0 {
		return "", errors.New("detection has no selection")
	}
	return condition, nil
}

// hasSelectionContent reports whether a selection carries at least one usable
// match. An empty map or empty list would produce a rule that never fires.
func hasSelectionContent(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		for _, item := range v {
			if hasSelectionContent(item) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, item := range v {
			if hasSelectionContent(item) {
				return true
			}
		}
		return false
	default:
		return true
	}
}
