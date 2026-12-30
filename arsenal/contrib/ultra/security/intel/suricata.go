package intel

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxSuricataBytes bounds one uploaded signature file.
const MaxSuricataBytes = 1 << 20

// ParseSuricata validates a Suricata rule file and returns one normalized entry
// per signature line. Comments and blank lines are ignored.
func ParseSuricata(content []byte) ([]*Rule, error) {
	if len(content) == 0 {
		return nil, errors.New("empty Suricata content")
	}
	if len(content) > MaxSuricataBytes {
		return nil, fmt.Errorf("Suricata content exceeds %d bytes", MaxSuricataBytes)
	}
	if !utf8.Valid(content) {
		return nil, errors.New("Suricata content is not valid UTF-8")
	}
	var out []*Rule
	seen := map[string]int{}
	lineNo := 0
	for _, raw := range strings.Split(string(content), "\n") {
		lineNo++
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sig, err := parseSuricataLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		externalID := sig.sid
		if externalID == "" {
			externalID = hashText(line)[:16]
		}
		if n := seen[externalID]; n > 0 {
			externalID = fmt.Sprintf("%s#%d", externalID, n+1)
		}
		seen[externalID]++
		name := sig.msg
		if name == "" {
			name = "suricata-" + externalID
		}
		out = append(out, &Rule{
			Format:      "suricata",
			ExternalID:  externalID,
			Name:        truncateRunes(name, MaxSigmaFieldRunes),
			Description: truncateRunes(sig.classtype, 4*MaxSigmaFieldRunes),
			Severity:    suricataSeverity(sig.priority, sig.classtype),
			Tags:        nonEmptySlice(sig.classtype),
			Logsource:   map[string]string{"product": "suricata", "proto": sig.proto},
			Content:     line,
			ContentHash: hashText(line),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no Suricata signature found")
	}
	return out, nil
}

type suricataSig struct {
	action, proto, sid, msg, classtype, priority string
}

func parseSuricataLine(line string) (suricataSig, error) {
	open := strings.Index(line, "(")
	close := strings.LastIndex(line, ")")
	if open <= 0 || close <= open {
		return suricataSig{}, errors.New("missing signature options")
	}
	header := strings.Fields(line[:open])
	if len(header) < 7 {
		return suricataSig{}, errors.New("incomplete signature header")
	}
	if header[4] != "->" && header[4] != "<>" {
		return suricataSig{}, errors.New("missing direction operator")
	}
	sig := suricataSig{action: header[0], proto: header[1]}
	for _, opt := range splitSuricataOptions(line[open+1 : close]) {
		key, value, ok := strings.Cut(opt, ":")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch strings.TrimSpace(key) {
		case "sid":
			sig.sid = strings.TrimSpace(value)
		case "msg":
			sig.msg = value
		case "classtype":
			sig.classtype = strings.TrimSpace(value)
		case "priority":
			sig.priority = strings.TrimSpace(value)
		}
	}
	return sig, nil
}

func splitSuricataOptions(s string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
			b.WriteRune(r)
		case r == ';' && !inQuote:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

func suricataSeverity(priority, classtype string) string {
	switch strings.TrimSpace(priority) {
	case "1":
		return "high"
	case "2":
		return "medium"
	case "3":
		return "low"
	}
	ct := strings.ToLower(classtype)
	switch {
	case strings.Contains(ct, "trojan"), strings.Contains(ct, "exploit"), strings.Contains(ct, "malware"):
		return "high"
	case strings.Contains(ct, "attempted"):
		return "medium"
	}
	return "medium"
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}
