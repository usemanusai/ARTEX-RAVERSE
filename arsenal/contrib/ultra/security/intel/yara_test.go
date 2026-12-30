package intel

import "testing"

const sampleYARA = `import "pe"

rule CredentialDump : credential theft
{
  meta:
    description = "looks for a credential dump"
    severity = "high"
    tags = "windows, credential"
  strings:
    $a = "sekurlsa" nocase
  condition:
    $a
}

rule SuspiciousLoader
{
  meta:
    level = "low"
  condition:
    true
}
`

func TestParseYARAExtractsRules(t *testing.T) {
	rules, err := ParseYARA([]byte(sampleYARA))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	first := rules[0]
	if first.Format != "yara" || first.ExternalID != "CredentialDump" || first.Severity != "high" {
		t.Fatalf("first = %+v", first)
	}
	if first.Description == "" || len(first.Tags) < 2 {
		t.Fatalf("metadata not extracted: %+v", first)
	}
	if rules[1].Severity != "low" {
		t.Fatalf("severity override failed: %+v", rules[1])
	}
	if !containsText(first.Content, `import "pe"`) {
		t.Fatal("file-level import was dropped")
	}
}

func TestParseYARARejectsBrokenInput(t *testing.T) {
	cases := []string{
		"",
		"not a rule",
		"rule Broken { strings: $a = \"x\" }",
		"rule Open { condition: true",
	}
	for _, c := range cases {
		if _, err := ParseYARA([]byte(c)); err == nil {
			t.Fatalf("accepted broken YARA: %q", c)
		}
	}
}

func containsText(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
