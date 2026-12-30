package intel

import (
	"strings"
	"testing"
)

const testStixBundle = `{
  "type": "bundle",
  "id": "bundle--11111111-2222-3333-4444-555555555555",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--aaaaaaaa-2222-3333-4444-555555555555",
      "name": "C2 addresses",
      "pattern": "[ipv4-addr:value = '203.0.113.10'] OR [ipv4-addr:value = '203.0.113.11']",
      "pattern_type": "stix",
      "valid_from": "2026-01-02T03:04:05Z",
      "confidence": 80
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--bbbbbbbb-2222-3333-4444-555555555555",
      "pattern": "[file:hashes.'SHA-256' = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']",
      "valid_from": "2026-01-02T03:04:05Z"
    },
    {
      "type": "malware",
      "spec_version": "2.1",
      "id": "malware--cccccccc-2222-3333-4444-555555555555",
      "name": "not-an-indicator"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--dddddddd-2222-3333-4444-555555555555",
      "pattern": "[url:value = 'http://evil.example/a']"
    }
  ]
}`

func TestParseStixBundleExtractsIndicators(t *testing.T) {
	bundle, err := ParseStixBundle([]byte(testStixBundle))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Objects) != 3 {
		t.Fatalf("accepted objects=%d, want 3", len(bundle.Objects))
	}
	// The URL indicator has no valid_from, which STIX requires: it must be
	// rejected rather than stamped with "now".
	if len(bundle.Rejected) != 1 || !strings.Contains(bundle.Rejected[0].Reason, "valid_from") {
		t.Fatalf("rejected=%+v", bundle.Rejected)
	}
	kinds := map[string][]string{}
	for _, ind := range bundle.Indicators {
		kinds[ind.Kind] = append(kinds[ind.Kind], ind.Value)
		if ind.Confidence != 0.8 && ind.Kind != "file_hash" {
			t.Fatalf("indicator %+v did not inherit the object confidence", ind)
		}
	}
	if len(kinds["ipv4"]) != 2 || len(kinds["file_hash"]) != 1 {
		t.Fatalf("indicators=%+v", bundle.Indicators)
	}
	if _, ok := kinds["url"]; ok {
		t.Fatal("a rejected object must not contribute indicators")
	}
}

func TestParseStixBundleRejectsMalformedInput(t *testing.T) {
	cases := map[string]string{
		"empty":         ``,
		"not json":      `{`,
		"not a bundle":  `{"type":"indicator","id":"indicator--aaaaaaaa-2222-3333-4444-555555555555"}`,
		"no objects":    `{"type":"bundle","id":"bundle--11111111-2222-3333-4444-555555555555","objects":[]}`,
		"bad bundle id": `{"type":"bundle","id":"nope","objects":[{"type":"malware","id":"malware--cccccccc-2222-3333-4444-555555555555"}]}`,
	}
	for name, doc := range cases {
		if _, err := ParseStixBundle([]byte(doc)); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	if _, err := ParseStixBundle([]byte(strings.Repeat("a", MaxStixBytes+1))); err == nil {
		t.Fatal("expected oversized bundle rejection")
	}
}

func TestParseStixObjectFieldRules(t *testing.T) {
	build := func(id, extra string) string {
		return `{"type":"bundle","objects":[{"type":"indicator","spec_version":"2.1","id":"` + id + `","pattern":"[domain-name:value = 'evil.example']","valid_from":"2026-01-02T03:04:05Z"` + extra + `}]}`
	}
	if _, err := ParseStixBundle([]byte(build("indicator--aaaaaaaa-2222-3333-4444-555555555555", `,"confidence":150`))); err != nil {
		t.Fatal(err)
	}
	bundle, err := ParseStixBundle([]byte(build("indicator--aaaaaaaa-2222-3333-4444-555555555555", `,"confidence":150`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Rejected) != 1 {
		t.Fatalf("confidence out of range must reject the object: %+v", bundle.Rejected)
	}

	// id type prefix must match the object type.
	bundle, err = ParseStixBundle([]byte(build("malware--aaaaaaaa-2222-3333-4444-555555555555", "")))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Rejected) != 1 || !strings.Contains(bundle.Rejected[0].Reason, "does not match") {
		t.Fatalf("rejected=%+v", bundle.Rejected)
	}
}
