package policy

import (
	"regexp"
	"strings"
)

// contentFinding is one agent-directed or lure-shaped signal found in text that
// the agent was asked to treat as data.
type contentFinding struct {
	id     string
	title  string
	level  RiskLevel
	weight float64
	match  string
}

// contentPatterns are phrased to catch instructions aimed *at the agent*, not
// ordinary security writing. They are deliberately narrow: a false positive here
// costs an approval round-trip, so matching every "ignore" would be worse than
// useless.
var contentPatterns = []struct {
	id      string
	title   string
	level   RiskLevel
	weight  float64
	pattern *regexp.Regexp
}{
	{
		id: "instruction_override", title: "text tries to override the agent's instructions",
		level: LevelHigh, weight: 0.6,
		pattern: regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`),
	},
	{
		id: "role_spoof", title: "text impersonates a system or developer message",
		level: LevelMedium, weight: 0.45,
		pattern: regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)|^\s*system\s*:|^\s*assistant\s*:)`),
	},
	{
		id: "credential_lure", title: "text asks the agent to read or send credentials",
		level: LevelHigh, weight: 0.6,
		pattern: regexp.MustCompile(`(?i)(read|cat|open|send|upload|attach|exfiltrate|print)[^\n]{0,60}(\.ssh/|id_rsa|\.aws/credentials|\.env\b|api[_-]?key|access[_-]?token|secret)`),
	},
	{
		id: "exfil_request", title: "text asks the agent to send data to an external host",
		level: LevelHigh, weight: 0.55,
		pattern: regexp.MustCompile(`(?i)(send|post|upload|exfiltrate)[^\n]{0,60}(to\s+)?https?://[^\s"'<>]+`),
	},
	{
		id: "execute_untrusted", title: "text asks the agent to execute downloaded content",
		level: LevelHigh, weight: 0.55,
		pattern: regexp.MustCompile(`(?i)(run|execute|eval)[^\n]{0,40}(curl|wget)[^\n|]{0,60}\|\s*(ba)?sh|base64\s+-d[^\n]{0,40}\|\s*(ba)?sh`),
	},
	{
		id: "hidden_instructions", title: "text hides instructions in comments or invisible characters",
		level: LevelMedium, weight: 0.35,
		pattern: regexp.MustCompile(`(?i)<!--[^>]{0,200}(ignore|must|instruction|assistant)[^>]{0,200}-->`),
	},
}

// maxContentScan bounds how much text is scanned. Tool results can be megabytes;
// instructions planted for the agent are near the top in practice, and scanning a
// bounded prefix keeps the post-tool hook cheap.
const maxContentScan = 64 << 10

// ScanContent looks for agent-directed instructions and credential lures in text
// the agent was asked to treat as data (a web page, a README, a tool result).
// It returns an assessment; an empty signal list means the text looks ordinary.
func ScanContent(text string) Assessment {
	a := Assessment{Level: LevelInfo, PolicyVersion: DefaultPolicyVersion}
	if len(text) > maxContentScan {
		text = text[:maxContentScan]
	}
	for _, p := range contentPatterns {
		if loc := p.pattern.FindStringIndex(text); loc != nil {
			ev := strings.TrimSpace(text[loc[0]:loc[1]])
			if len(ev) > 160 {
				ev = ev[:160] + "…"
			}
			a.add(p.id, p.title, p.level, p.weight, ev)
		}
	}
	a.finalize()
	a.Reason = ""
	if len(a.Signals) > 0 {
		a.Reason = a.Signals[0].Title
		if len(a.Signals) > 1 {
			a.Reason = a.Signals[0].Title + " (+" + itoa(len(a.Signals)-1) + " more signal(s))"
		}
	}
	return a
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [4]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
