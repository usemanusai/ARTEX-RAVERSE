package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// STIX 2.1 bundles are untrusted input like any other feed. The limits below
// bound what one upload can cost: a bundle is parsed into memory in full.
const (
	MaxStixBytes       = 2 << 20
	MaxStixObjects     = 5000
	MaxStixObjectBytes = 128 << 10
	MaxStixFieldRunes  = 512
)

// StixIndicator is one IOC extracted from an indicator object's pattern.
type StixIndicator struct {
	Kind       string
	Value      string
	Confidence float64
	ValidFrom  time.Time
	ValidUntil *time.Time
	StixID     string
}

// StixObject is one structurally valid object from a bundle. Raw is kept so the
// original object can be re-examined without trusting the normalized columns.
type StixObject struct {
	StixID      string
	Type        string
	Name        string
	Description string
	Pattern     string
	PatternType string
	Confidence  float64
	Revoked     bool
	ValidFrom   *time.Time
	ValidUntil  *time.Time
	Raw         []byte
	ContentHash string
}

// StixRejection is an object that failed validation. Rejected objects stay out
// of the registry but the reason is reported so an operator can fix the feed.
type StixRejection struct {
	Index  int
	StixID string
	Type   string
	Reason string
	Raw    []byte
}

// StixBundle is the parsed form of one upload. Indicators are deduplicated by
// (kind, value); the first occurrence wins.
type StixBundle struct {
	ID         string
	Objects    []StixObject
	Indicators []StixIndicator
	Rejected   []StixRejection
}

type stixEnvelope struct {
	Type    string            `json:"type"`
	ID      string            `json:"id"`
	Objects []json.RawMessage `json:"objects"`
}

type stixRawObject struct {
	Type        string          `json:"type"`
	ID          string          `json:"id"`
	SpecVersion string          `json:"spec_version"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Pattern     string          `json:"pattern"`
	PatternType string          `json:"pattern_type"`
	Confidence  *float64        `json:"confidence"`
	Revoked     bool            `json:"revoked"`
	ValidFrom   string          `json:"valid_from"`
	ValidUntil  string          `json:"valid_until"`
	Created     string          `json:"created"`
	Modified    string          `json:"modified"`
	Labels      json.RawMessage `json:"labels"`
}

var (
	stixIDPattern = regexp.MustCompile(`^[a-z0-9-]+--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	stixTypeName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	// One comparison expression inside a pattern: [object-type:path = 'value'].
	// Negations and fuzzy operators are recognized only so they can be skipped;
	// they do not produce an indicator.
	stixComparison = regexp.MustCompile(`(?i)([a-z0-9-]+)\s*:\s*([a-z0-9_.'\-]+)\s*(!=|=|IN|LIKE|MATCHES)\s*`)
	stixQuoted     = regexp.MustCompile(`^'([^']*)'`)
)

// ParseStixBundle validates one STIX 2.1 bundle and extracts the IOCs carried by
// its indicator objects. Structural problems with the bundle itself are errors;
// problems with individual objects are collected in Rejected so one bad object
// does not throw away an otherwise usable feed.
func ParseStixBundle(content []byte) (*StixBundle, error) {
	if len(content) == 0 {
		return nil, errors.New("empty STIX bundle")
	}
	if len(content) > MaxStixBytes {
		return nil, fmt.Errorf("STIX bundle exceeds %d bytes", MaxStixBytes)
	}
	if !utf8.Valid(content) {
		return nil, errors.New("STIX bundle is not valid UTF-8")
	}
	var env stixEnvelope
	if err := json.Unmarshal(content, &env); err != nil {
		return nil, fmt.Errorf("invalid STIX JSON: %w", err)
	}
	if strings.TrimSpace(env.Type) != "bundle" {
		return nil, fmt.Errorf("expected a STIX bundle, got type %q", env.Type)
	}
	if env.ID != "" && !stixIDPattern.MatchString(env.ID) {
		return nil, fmt.Errorf("bundle id %q is not a STIX id", env.ID)
	}
	if len(env.Objects) == 0 {
		return nil, errors.New("STIX bundle has no objects")
	}
	if len(env.Objects) > MaxStixObjects {
		return nil, fmt.Errorf("STIX bundle exceeds %d objects", MaxStixObjects)
	}

	bundle := &StixBundle{ID: env.ID, Objects: []StixObject{}, Indicators: []StixIndicator{}, Rejected: []StixRejection{}}
	seen := map[string]bool{}
	for i, raw := range env.Objects {
		if len(raw) == 0 {
			bundle.Rejected = append(bundle.Rejected, StixRejection{Index: i, Reason: "empty object"})
			continue
		}
		if len(raw) > MaxStixObjectBytes {
			bundle.Rejected = append(bundle.Rejected, StixRejection{Index: i, Reason: "object is too large"})
			continue
		}
		obj, rej := parseStixObject(raw)
		if rej != nil {
			rej.Index = i
			bundle.Rejected = append(bundle.Rejected, *rej)
			continue
		}
		bundle.Objects = append(bundle.Objects, *obj)
		if obj.Type != "indicator" || obj.Pattern == "" {
			continue
		}
		for _, ind := range stixPatternIndicators(*obj) {
			key := ind.Kind + "\x00" + ind.Value
			if seen[key] {
				continue
			}
			seen[key] = true
			bundle.Indicators = append(bundle.Indicators, ind)
		}
	}
	return bundle, nil
}

// parseStixObject validates the fields every STIX object must carry and the
// timestamps this product stores. Unknown object types are accepted: bundles
// routinely contain relationships and marking definitions that are not ours to
// interpret, and discarding them would silently truncate the feed.
func parseStixObject(raw []byte) (*StixObject, *StixRejection) {
	var o stixRawObject
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, &StixRejection{Reason: "invalid JSON object: " + err.Error()}
	}
	rej := &StixRejection{StixID: strings.TrimSpace(o.ID), Type: strings.TrimSpace(o.Type)}
	if o.Type == "" {
		rej.Reason = "object has no type"
		return nil, rej
	}
	if !stixTypeName.MatchString(o.Type) {
		rej.Reason = "object type is not a STIX type name"
		return nil, rej
	}
	if o.ID == "" {
		rej.Reason = "object has no id"
		return nil, rej
	}
	if !stixIDPattern.MatchString(o.ID) {
		rej.Reason = "object id is not a STIX id"
		return nil, rej
	}
	if !strings.HasPrefix(o.ID, o.Type+"--") {
		rej.Reason = "object id does not match its type"
		return nil, rej
	}
	if o.SpecVersion != "" && o.SpecVersion != "2.1" {
		rej.Reason = fmt.Sprintf("unsupported spec_version %q (only 2.1)", o.SpecVersion)
		return nil, rej
	}
	if utf8.RuneCountInString(o.Name) > 4*MaxStixFieldRunes {
		rej.Reason = "name is too long"
		return nil, rej
	}
	if utf8.RuneCountInString(o.Description) > 4*MaxStixFieldRunes {
		rej.Reason = "description is too long"
		return nil, rej
	}
	if utf8.RuneCountInString(o.Pattern) > 16*MaxStixFieldRunes {
		rej.Reason = "pattern is too long"
		return nil, rej
	}
	if o.Confidence != nil && (*o.Confidence < 0 || *o.Confidence > 100) {
		rej.Reason = "confidence must be between 0 and 100"
		return nil, rej
	}
	// An omitted confidence is unknown, not zero: default to the same neutral
	// 0.5 the manual IOC importer uses.
	confidence := 0.5
	if o.Confidence != nil {
		confidence = *o.Confidence / 100
	}

	obj := &StixObject{
		StixID:      o.ID,
		Type:        o.Type,
		Name:        strings.TrimSpace(o.Name),
		Description: strings.TrimSpace(o.Description),
		Pattern:     strings.TrimSpace(o.Pattern),
		PatternType: strings.TrimSpace(o.PatternType),
		Confidence:  confidence,
		Revoked:     o.Revoked,
		Raw:         append([]byte(nil), raw...),
	}
	if o.Type == "indicator" {
		if obj.Pattern == "" {
			rej.Reason = "indicator has no pattern"
			return nil, rej
		}
		if obj.PatternType != "" && obj.PatternType != "stix" {
			rej.Reason = fmt.Sprintf("unsupported pattern_type %q", obj.PatternType)
			return nil, rej
		}
		if obj.PatternType == "" {
			obj.PatternType = "stix"
		}
	}
	validFrom, err := parseStixTime(o.ValidFrom)
	if err != nil {
		rej.Reason = "valid_from: " + err.Error()
		return nil, rej
	}
	validUntil, err := parseStixTime(o.ValidUntil)
	if err != nil {
		rej.Reason = "valid_until: " + err.Error()
		return nil, rej
	}
	if validFrom != nil && validUntil != nil && !validUntil.After(*validFrom) {
		rej.Reason = "valid_until is not after valid_from"
		return nil, rej
	}
	obj.ValidFrom, obj.ValidUntil = validFrom, validUntil
	if o.Type == "indicator" && validFrom == nil {
		// STIX requires valid_from on indicators. Falling back to "now" would
		// invent provenance, so the object is rejected instead.
		rej.Reason = "indicator has no valid_from"
		return nil, rej
	}
	sum := sha256.Sum256(raw)
	obj.ContentHash = hex.EncodeToString(sum[:])
	return obj, nil
}

func parseStixTime(value string) (*time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil, errors.New("not an RFC3339 timestamp")
	}
	t = t.UTC()
	return &t, nil
}

// stixPatternIndicators extracts equality comparisons from a STIX pattern. The
// pattern language is large; only the shapes that map to our IOC types are
// read, and anything else is ignored rather than guessed at.
func stixPatternIndicators(obj StixObject) []StixIndicator {
	out := []StixIndicator{}
	rest := obj.Pattern
	for {
		loc := stixComparison.FindStringSubmatchIndex(rest)
		if loc == nil {
			return out
		}
		objectType := strings.ToLower(rest[loc[2]:loc[3]])
		path := strings.ToLower(rest[loc[4]:loc[5]])
		op := strings.ToUpper(rest[loc[6]:loc[7]])
		rest = rest[loc[1]:]
		if op != "=" && op != "IN" {
			continue
		}
		kind, ok := stixPathKind(objectType, path)
		if !ok {
			continue
		}
		for _, value := range stixComparisonValues(rest, op) {
			out = append(out, StixIndicator{
				Kind: kind, Value: value, Confidence: obj.Confidence,
				ValidFrom: derefTime(obj.ValidFrom), ValidUntil: obj.ValidUntil, StixID: obj.StixID,
			})
		}
	}
}

// stixComparisonValues reads the quoted value(s) that follow an operator. For
// IN, the parenthesized list is consumed; for =, one quoted string.
func stixComparisonValues(rest, op string) []string {
	rest = strings.TrimSpace(rest)
	if op == "=" {
		m := stixQuoted.FindStringSubmatch(rest)
		if m == nil {
			return nil
		}
		return []string{m[1]}
	}
	if !strings.HasPrefix(rest, "(") {
		return nil
	}
	end := strings.IndexByte(rest, ')')
	if end < 0 {
		return nil
	}
	values := []string{}
	for _, m := range stixQuoted.FindAllStringSubmatch(rest[:end], -1) {
		values = append(values, m[1])
	}
	return values
}

func stixPathKind(objectType, path string) (string, bool) {
	switch objectType {
	case "ipv4-addr":
		return "ipv4", path == "value"
	case "ipv6-addr":
		return "ipv6", path == "value"
	case "domain-name":
		return "domain", path == "value"
	case "url":
		return "url", path == "value"
	case "file":
		switch path {
		case "hashes.'sha-256'", "hashes.sha-256":
			return "file_hash", true
		case "hashes.'sha-1'", "hashes.sha-1":
			return "file_hash", true
		case "hashes.'md5'", "hashes.md5":
			return "file_hash", true
		}
	}
	return "", false
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
