package intel

import "testing"

const sampleSuricata = `# demo rules
alert tcp any any -> any 443 (msg:"Suspicious TLS client"; sid:1000001; rev:1; classtype:trojan-activity; priority:1;)
drop udp any any -> 198.51.100.10 53 (msg:"C2 DNS"; sid:1000002; rev:2;)
`

func TestParseSuricataExtractsSignatures(t *testing.T) {
	rules, err := ParseSuricata([]byte(sampleSuricata))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	if rules[0].ExternalID != "1000001" || rules[0].Name != "Suspicious TLS client" {
		t.Fatalf("first = %+v", rules[0])
	}
	if rules[0].Severity != "high" || rules[0].Logsource["proto"] != "tcp" {
		t.Fatalf("first metadata = %+v", rules[0])
	}
	if rules[1].ExternalID != "1000002" || rules[1].Severity != "medium" {
		t.Fatalf("second = %+v", rules[1])
	}
}

func TestParseSuricataRejectsBrokenInput(t *testing.T) {
	for _, c := range []string{"", "# only comments", "alert tcp any any -> any any", "alert tcp (msg:x;)"} {
		if _, err := ParseSuricata([]byte(c)); err == nil {
			t.Fatalf("accepted broken Suricata: %q", c)
		}
	}
}
