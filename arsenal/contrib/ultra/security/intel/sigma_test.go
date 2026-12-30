package intel

import (
	"strings"
	"testing"
)

const validSigma = `title: Suspicious SSH Login
id: 11111111-2222-3333-4444-555555555555
status: experimental
description: Detects a burst of failed SSH logins.
level: high
tags:
  - attack.credential_access
  - attack.t1110
logsource:
  product: linux
  service: sshd
detection:
  selection:
    CommandLine|contains:
      - 'Failed password'
  condition: selection
`

func TestParseSigmaNormalizesValidRule(t *testing.T) {
	rule, err := ParseSigma([]byte(validSigma))
	if err != nil {
		t.Fatal(err)
	}
	if rule.ExternalID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("external id=%q", rule.ExternalID)
	}
	if rule.Name != "Suspicious SSH Login" {
		t.Fatalf("name=%q", rule.Name)
	}
	if rule.Severity != "high" {
		t.Fatalf("severity=%q", rule.Severity)
	}
	if rule.Logsource["product"] != "linux" || rule.Logsource["service"] != "sshd" {
		t.Fatalf("logsource=%v", rule.Logsource)
	}
	if len(rule.Tags) != 2 {
		t.Fatalf("tags=%v", rule.Tags)
	}
	if rule.ContentHash == "" || len(rule.ContentHash) != 64 {
		t.Fatalf("content hash=%q", rule.ContentHash)
	}
	if rule.Content != validSigma {
		t.Fatal("raw content was not preserved verbatim")
	}
}

func TestParseSigmaDefaultsSeverityToMedium(t *testing.T) {
	doc := strings.Replace(validSigma, "level: high\n", "", 1)
	rule, err := ParseSigma([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if rule.Severity != "medium" {
		t.Fatalf("severity=%q, want medium", rule.Severity)
	}
}

func TestParseSigmaRejectsUntrustedOrIncompleteDocuments(t *testing.T) {
	cases := map[string]string{
		"empty":                "",
		"invalid yaml":         "title: [unterminated",
		"missing title":        strings.Replace(validSigma, "title: Suspicious SSH Login\n", "", 1),
		"missing id":           strings.Replace(validSigma, "id: 11111111-2222-3333-4444-555555555555\n", "", 1),
		"missing logsource":    strings.Replace(validSigma, "logsource:\n  product: linux\n  service: sshd\n", "", 1),
		"missing detection":    strings.Replace(validSigma, "detection:\n  selection:\n    CommandLine|contains:\n      - 'Failed password'\n  condition: selection\n", "", 1),
		"unknown level":        strings.Replace(validSigma, "level: high", "level: totally-bad", 1),
		"no selection content": strings.Replace(validSigma, "    CommandLine|contains:\n      - 'Failed password'\n", "    CommandLine|contains: []\n", 1),
	}
	for name, doc := range cases {
		if _, err := ParseSigma([]byte(doc)); err == nil {
			t.Errorf("%s: expected rejection, got nil error", name)
		}
	}
}

func TestParseSigmaRejectsOversizedInput(t *testing.T) {
	big := make([]byte, MaxSigmaBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	if _, err := ParseSigma(big); err == nil {
		t.Fatal("expected size rejection")
	}
}
