package validation

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Detection results arrive from systems we do not control: a SIEM export, a
// syslog relay, a hand-made CSV. The connector layer is the one place that
// untrusted text becomes a typed record; everything downstream works on Records.
const (
	MaxImportBytes   = 4 << 20
	MaxImportRecords = 10000
)

// Record is one observed detection outcome, before it is matched to a case.
type Record struct {
	Case      string
	Observed  bool
	AlertRef  string
	Severity  string
	LatencyMs int
	Evidence  string
}

// RecordRejection is a line that could not be turned into a Record. Rejections
// are returned rather than dropped so an operator can fix the export.
type RecordRejection struct {
	Line   int
	Reason string
}

// ParseRecords reads csv, jsonl or syslog content. The format is explicit:
// sniffing a format from ambiguous text would silently misread a feed.
func ParseRecords(format string, content []byte) ([]Record, []RecordRejection, error) {
	if len(content) == 0 {
		return nil, nil, errors.New("import is empty")
	}
	if len(content) > MaxImportBytes {
		return nil, nil, fmt.Errorf("import exceeds %d bytes", MaxImportBytes)
	}
	if !utf8.Valid(content) {
		return nil, nil, errors.New("import is not valid UTF-8")
	}
	switch format {
	case "csv":
		return parseCSV(content)
	case "jsonl":
		return parseJSONL(content)
	case "syslog":
		return parseSyslog(content)
	}
	return nil, nil, fmt.Errorf("unknown import format %q (csv, jsonl, syslog)", format)
}

func parseCSV(content []byte) ([]Record, []RecordRejection, error) {
	r := csv.NewReader(strings.NewReader(string(content)))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err == io.EOF {
		return nil, nil, errors.New("csv has no header")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("csv header: %w", err)
	}
	index := map[string]int{}
	for i, name := range header {
		index[strings.ToLower(strings.TrimSpace(name))] = i
	}
	if _, ok := index["case"]; !ok {
		return nil, nil, errors.New(`csv needs a "case" column`)
	}
	records := []Record{}
	rejected := []RecordRejection{}
	for line := 2; ; line++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: err.Error()})
			continue
		}
		rec, reason := recordFromFields(func(name string) string {
			i, ok := index[name]
			if !ok || i >= len(row) {
				return ""
			}
			return row[i]
		})
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

func parseJSONL(content []byte) ([]Record, []RecordRejection, error) {
	records := []Record{}
	rejected := []RecordRejection{}
	for i, raw := range strings.Split(string(content), "\n") {
		line := i + 1
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: "invalid JSON: " + err.Error()})
			continue
		}
		rec, reason := recordFromJSON(obj)
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

// parseSyslog reads RFC5424 and RFC3164 lines. Case attribution comes from
// explicit structured data or key=value pairs; it is never inferred from a
// message body, because a guessed case name would corrupt the report.
func parseSyslog(content []byte) ([]Record, []RecordRejection, error) {
	records := []Record{}
	rejected := []RecordRejection{}
	for i, raw := range strings.Split(string(content), "\n") {
		line := i + 1
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		fields, err := syslogFields(text)
		if err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: err.Error()})
			continue
		}
		rec, reason := recordFromFields(func(name string) string { return fields[name] })
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

// syslogFields strips the syslog header and returns the key=value pairs found in
// structured data or the message. Both `key="value"` and `key=value` are read.
func syslogFields(line string) (map[string]string, error) {
	rest := line
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return nil, errors.New("syslog priority is not closed")
		}
		if _, err := strconv.Atoi(rest[1:end]); err != nil {
			return nil, errors.New("syslog priority is not a number")
		}
		rest = rest[end+1:]
	} else {
		return nil, errors.New("line is not syslog (no priority)")
	}
	// RFC5424: VERSION SP TIMESTAMP SP HOST SP APP SP PROCID SP MSGID SP SD [SP MSG]
	if strings.HasPrefix(rest, "1 ") {
		parts := strings.SplitN(rest, " ", 7)
		if len(parts) < 7 {
			return nil, errors.New("RFC5424 header is truncated")
		}
		rest = parts[6]
	}
	fields := map[string]string{}
	parseKeyValues(rest, fields)
	if len(fields) == 0 {
		return nil, errors.New("no key=value fields in syslog record")
	}
	return fields, nil
}

// parseKeyValues extracts key="quoted" and key=bare pairs. Nested brackets and
// escaped quotes inside structured data are handled by tracking the quote state.
func parseKeyValues(text string, out map[string]string) {
	for i := 0; i < len(text); i++ {
		start := i
		for i < len(text) && (isKeyByte(text[i])) {
			i++
		}
		if i == start || i >= len(text) || text[i] != '=' {
			continue
		}
		key := strings.ToLower(text[start:i])
		i++
		if i >= len(text) {
			return
		}
		if text[i] == '"' {
			i++
			var b strings.Builder
			for i < len(text) && text[i] != '"' {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				b.WriteByte(text[i])
				i++
			}
			if _, exists := out[key]; !exists {
				out[key] = b.String()
			}
			continue
		}
		valueStart := i
		for i < len(text) && text[i] != ' ' && text[i] != ']' && text[i] != ',' {
			i++
		}
		if _, exists := out[key]; !exists {
			out[key] = text[valueStart:i]
		}
	}
}

func isKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func recordFromJSON(obj map[string]any) (Record, string) {
	str := func(key string) string {
		v, _ := obj[key].(string)
		return strings.TrimSpace(v)
	}
	observed := false
	switch v := obj["observed"].(type) {
	case bool:
		observed = v
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Record{}, `"observed" must be a boolean`
		}
		observed = parsed
	case nil:
	default:
		return Record{}, `"observed" must be a boolean`
	}
	latency := 0
	if v, ok := obj["latency_ms"]; ok && v != nil {
		switch n := v.(type) {
		case float64:
			latency = int(n)
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil {
				return Record{}, `"latency_ms" must be an integer`
			}
			latency = parsed
		default:
			return Record{}, `"latency_ms" must be an integer`
		}
	}
	return recordFromFields(func(name string) string {
		if name == "case" {
			return str("case")
		}
		if name == "observed" {
			return strconv.FormatBool(observed)
		}
		if name == "latency_ms" {
			return strconv.Itoa(latency)
		}
		return str(name)
	})
}

// recordFromFields is the shared shape check. A record without a case cannot be
// attributed, so it is rejected instead of being attached to an arbitrary case.
func recordFromFields(get func(string) string) (Record, string) {
	name := strings.TrimSpace(get("case"))
	if name == "" {
		return Record{}, `missing "case"`
	}
	rec := Record{
		Case:     name,
		AlertRef: strings.TrimSpace(get("alert_ref")),
		Severity: strings.TrimSpace(get("severity")),
		Evidence: strings.TrimSpace(get("evidence")),
	}
	rawObserved := strings.TrimSpace(get("observed"))
	if rawObserved != "" {
		parsed, err := strconv.ParseBool(rawObserved)
		if err != nil {
			return Record{}, `"observed" must be true or false`
		}
		rec.Observed = parsed
	}
	rawLatency := strings.TrimSpace(get("latency_ms"))
	if rawLatency != "" {
		parsed, err := strconv.Atoi(rawLatency)
		if err != nil {
			return Record{}, `"latency_ms" must be an integer`
		}
		rec.LatencyMs = parsed
	}
	return rec, ""
}
