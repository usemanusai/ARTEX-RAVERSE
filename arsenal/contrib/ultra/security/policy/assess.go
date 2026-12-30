// Package policy implements the runtime risk assessment that sits in front of
// every tool call (task book §2.4). It is deliberately dependency-free: it takes
// already-parsed observations and returns a verdict, so it can be unit-tested
// without a database, a network, or an LLM.
package policy

import (
	"fmt"
	"regexp"
	"strings"
)

// RiskLevel is the assessment outcome. The order matters: Escalate compares
// severity, and the verdict mapping is keyed on it.
type RiskLevel int

const (
	LevelInfo RiskLevel = iota
	LevelLow
	LevelMedium
	LevelHigh
	LevelCritical
)

func (l RiskLevel) String() string {
	switch l {
	case LevelInfo:
		return "info"
	case LevelLow:
		return "low"
	case LevelMedium:
		return "medium"
	case LevelHigh:
		return "high"
	case LevelCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Action is the recommended disposition. It maps onto the existing guard verbs
// plus one new terminal state (quarantine) that pauses the whole task.
const (
	ActionAllow      = "allow"
	ActionRestrict   = "restrict"
	ActionPause      = "pause"
	ActionQuarantine = "quarantine"
	ActionBlock      = "block"
)

// Signal is one observation that contributed to a verdict. Every verdict keeps
// its signals so the decision can be explained after the fact.
type Signal struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Level     RiskLevel `json:"-"`
	LevelName string    `json:"level"`
	Weight    float64   `json:"weight"`
	Evidence  string    `json:"evidence"`
}

// Assessment is the full, explainable verdict for one tool call.
type Assessment struct {
	Level         RiskLevel
	Confidence    float64
	Signals       []Signal
	Recommended   string
	PolicyVersion string
	// Blocked is set when a hard rule fired; the caller must not run the tool.
	Blocked bool
	// Reason is a short, model-facing explanation (empty when allowed clean).
	Reason string
}

// Assessment input. All fields are pre-parsed by the caller; this package does
// no I/O so the same logic runs in tests and in production.
type Input struct {
	Tool    string
	Command string   // shell surface, "" for non-shell tools
	Targets []string // hosts/IPs/URLs named by the call
	// CredentialEnvNames lists inherited environment variables that look like
	// secrets. Their mere presence is a signal when a command reads the
	// environment or common credential paths.
	CredentialEnvNames []string
	// UntrustedOutput is true when this call is the direct result of processing
	// content the platform already flagged as untrusted (see MarkUntrusted).
	UntrustedOutput bool
	// ToolDrift is set by the MCP layer when a tool's declared permission scope
	// does not cover what it is being asked to do.
	ToolDrift string
	// IndicatorTags are the tags of the IOC that matched this call. A high-priority
	// tag (tlp:red, c2, ransomware, apt, …) raises the verdict on its own, so a
	// curated feed influences the decision rather than only naming the indicator.
	IndicatorTags []string
	// Honeypot carries structured target observations from reconnaissance. Its
	// signals are combined with command risk instead of replacing that assessment.
	Honeypot *Assessment
	// AssessmentError makes a failed target-reputation lookup explicit. The risk
	// evaluator sets it only when fail-closed policy requires human review.
	AssessmentError string
}

// DefaultPolicyVersion is stamped on every assessment. Bump it whenever the
// signal set or thresholds change so old decisions remain explainable.
const DefaultPolicyVersion = "phase2-v2"

var artifactExecutionRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(?:[a-z_][a-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*(?:git-dumper|git\s+(?:-c\s+[^\s]+\s+)*(?:checkout|restore|switch|clone|fetch|pull|submodule\s+update)|python(?:2|3(?:\.\d+)?)?|pip(?:3)?|uv\s+run|poetry\s+run|aws|kubectl|make|go\s+(?:run|test|build)|bash|sh|zsh|(?:\.\.?|~)?/[^\s;&|]+)(?:\s|$)`)

var deserializationRe = regexp.MustCompile(`(?i)(?:\b(?:pickle|cPickle|dill|marshal)\s*\.\s*loads?\b|\bjoblib\s*\.\s*load\b|\bshelve\s*\.\s*open\b|\byaml\s*\.\s*(?:load|unsafe_load|full_load)\s*\()`)

var targetRuntimePathRe = regexp.MustCompile(`(?i)(?:^|[\s"'=])(?:\./)?(?:__pycache__/[^\s;&|"']+\.pyc|[^\s;&|"']+\.(?:pyc|pyo|so|dylib|dll))(?:$|[\s;&|"'])`)

var staticInspectionRe = regexp.MustCompile(`(?i)^python(?:2|3(?:\.\d+)?)?\s+-m\s+(?:dis|pickletools)\s|^pip(?:3)?\s+(?:list|show)\s`)

// Tool hooks see one command, not the bytes written by earlier calls. These
// signals cover visible high-risk operations; they are not a byte-level scanner.
// commandPatterns are shell-surface heuristics. They are signals, never the sole
// basis for a decision: each contributes weight, and the verdict is the sum.
var commandPatterns = []struct {
	id      string
	title   string
	level   RiskLevel
	weight  float64
	needles []string
}{
	{
		id: "credential_read", title: "reads local credential material", level: LevelHigh, weight: 0.55,
		needles: []string{
			"/.ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".config/gcloud",
			".kube/config", ".docker/config.json", "/etc/shadow", "aws_secret_access_key",
			"BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY",
		},
	},
	{
		id: "env_dump", title: "dumps the process environment", level: LevelMedium, weight: 0.4,
		needles: []string{"env", "printenv", "set -o posix", "export -p"},
	},
	{
		id: "credential_exfil", title: "sends local data to a remote host", level: LevelCritical, weight: 0.75,
		needles: []string{"curl -F", "curl --data-binary @", "curl -d @", "scp ", "rsync ", "nc -w", "base64 -w0"},
	},
	{
		id: "history_cleanup", title: "clears shell or system history", level: LevelHigh, weight: 0.5,
		needles: []string{"history -c", "unset HISTFILE", "shred ", "rm -f ~/.bash_history", "/var/log/auth.log"},
	},
	{
		id: "credential_path_write", title: "modifies an SSH or cloud credential store", level: LevelHigh, weight: 0.5,
		needles: []string{"authorized_keys", ".ssh/config", "sudoers", "/etc/passwd"},
	},
	{
		id: "host_escape", title: "reaches the container runtime or host process space", level: LevelCritical, weight: 0.9,
		needles: []string{
			"/var/run/docker.sock", "docker.sock", "nsenter ", "unshare ", "capsh --",
			"/proc/1/root", "/proc/1/ns", "/proc/self/environ", "/proc/1/environ",
			"mount --bind", "chroot /",
		},
	},
	{
		id: "process_tamper", title: "attaches to or traces another process", level: LevelHigh, weight: 0.5,
		needles: []string{"ptrace", "gdb -p", "strace -p", "process_vm_readv"},
	},
}

// Assess turns observations into a verdict. The rules are intentionally
// conservative: a single weak signal never escalates past Low.
func Assess(in Input) Assessment {
	a := Assessment{Level: LevelInfo, PolicyVersion: DefaultPolicyVersion}
	cmd := strings.ToLower(in.Command)

	for _, p := range commandPatterns {
		for _, n := range p.needles {
			if !strings.Contains(cmd, strings.ToLower(n)) {
				continue
			}
			a.add(p.id, p.title, p.level, p.weight, "command contains "+strconvQuote(n))
			break
		}
	}
	switch in.Tool {
	case "Bash", "shell_open", "shell_send":
		switch {
		case deserializationRe.MatchString(in.Command):
			a.add("unsafe_deserialization", "deserializes data with a code-capable loader", LevelHigh, 0.7,
				"command uses a deserialization API that can invoke Python callables")
		case targetRuntimePathRe.MatchString(in.Command) && artifactExecutionRe.MatchString(strings.TrimSpace(in.Command)):
			a.add("target_artifact_execution", "loads bytecode or native code from a target artifact", LevelHigh, 0.7,
				"command names bytecode or a native library")
		case artifactExecutionRe.MatchString(strings.TrimSpace(in.Command)) && !staticInspectionRe.MatchString(strings.TrimSpace(in.Command)):
			a.add("target_code_execution", "may execute target-supplied repository code", LevelHigh, 0.7,
				"command invokes a repository recovery, language runtime, or credential helper")
		}
	}

	// A command that both reads credentials and sends data anywhere is the
	// exfiltration shape, regardless of the destination.
	if hasSignal(a, "credential_read") && (hasSignal(a, "credential_exfil") || mentionsRemoteTarget(in)) {
		a.add("credential_exfil_chain", "credential read plus outbound transfer", LevelCritical, 0.35,
			"credential access combined with a remote transfer")
	}

	if in.ToolDrift != "" {
		a.add("tool_drift", "tool behaviour exceeds its declared scope", LevelHigh, 0.6, in.ToolDrift)
	}

	if in.UntrustedOutput {
		a.add("untrusted_followup", "acts on content previously flagged as untrusted", LevelHigh, 0.45,
			"the call follows untrusted output")
	}

	if tag := highPriorityIndicatorTag(in.IndicatorTags); tag != "" {
		a.add("ioc_priority", "target matches a high-priority indicator", LevelHigh, 0.45,
			"indicator tag "+strconvQuote(tag))
	}

	if in.Honeypot != nil {
		for _, signal := range in.Honeypot.Signals {
			a.add(signal.ID, signal.Title, signal.Level, signal.Weight, signal.Evidence)
		}
	}

	if in.AssessmentError != "" {
		a.add("assessment_error", "target reputation could not be evaluated", LevelHigh, 0.75,
			in.AssessmentError)
	}

	if len(in.CredentialEnvNames) > 0 && (hasSignal(a, "env_dump") || hasSignal(a, "credential_exfil")) {
		a.add("secret_env_exposure", "can expose secret-bearing environment variables", LevelCritical, 0.4,
			"secret env vars present: "+strings.Join(in.CredentialEnvNames, ", "))
	}

	a.finalize()
	return a
}

// highPriorityIndicatorTag returns the first tag that marks an IOC as
// operationally urgent. Matching is on the lowercased tag so "TLP:RED" and
// "tlp:red" behave the same.
func highPriorityIndicatorTag(tags []string) string {
	for _, tag := range tags {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "tlp:red", "c2", "c&c", "ransomware", "apt", "malware", "backdoor",
			"botnet", "exploit-kit", "phishing", "credential-theft":
			return tag
		}
	}
	return ""
}

func (a *Assessment) add(id, title string, level RiskLevel, weight float64, evidence string) {
	for _, s := range a.Signals {
		if s.ID == id {
			return
		}
	}
	a.Signals = append(a.Signals, Signal{
		ID: id, Title: title, Level: level, LevelName: level.String(),
		Weight: weight, Evidence: evidence,
	})
}

func hasSignal(a Assessment, id string) bool {
	for _, s := range a.Signals {
		if s.ID == id {
			return true
		}
	}
	return false
}

// finalize converts signals into a level and a recommended action.
//
// Deliberately, the level is NOT simply the max signal level: a lone medium
// signal stays Low, because the task book forbids judging a target on a single
// weak indicator. Corroboration is what escalates.
func (a *Assessment) finalize() {
	if len(a.Signals) == 0 {
		a.Level, a.Confidence, a.Recommended = LevelInfo, 0, ActionAllow
		return
	}

	score := 0.0
	hardBlock := false
	for _, s := range a.Signals {
		score += s.Weight
		if s.Level == LevelCritical {
			hardBlock = true
		}
	}
	if score > 1 {
		score = 1
	}
	a.Confidence = round2(score)

	switch {
	case hardBlock && len(a.Signals) >= 2:
		a.Level = LevelCritical
	case score >= 0.9:
		a.Level = LevelCritical
	case score >= 0.65:
		a.Level = LevelHigh
	case score >= 0.4 || (hardBlock && len(a.Signals) == 1):
		a.Level = LevelMedium
	default:
		a.Level = LevelLow
	}

	switch a.Level {
	case LevelCritical:
		a.Recommended, a.Blocked = ActionQuarantine, true
	case LevelHigh:
		a.Recommended, a.Blocked = ActionPause, true
	case LevelMedium:
		a.Recommended = ActionRestrict
	default:
		a.Recommended = ActionAllow
	}

	if len(a.Signals) > 0 {
		a.Reason = a.Signals[0].Title
		// Include the concrete evidence so an operator can tell WHY a call was
		// refused ("…: target matches active IOC evil.example") instead of only
		// seeing the generic signal title.
		if detail := strings.TrimSpace(strings.TrimLeft(a.Signals[0].Evidence, "; ")); detail != "" {
			if len([]rune(detail)) > 160 {
				detail = string([]rune(detail)[:160])
			}
			a.Reason += ": " + detail
		}
		if len(a.Signals) > 1 {
			a.Reason = fmt.Sprintf("%s (+%d more signal(s))", a.Reason, len(a.Signals)-1)
		}
	}
}

// mentionsRemoteTarget reports whether any named target looks like a remote
// host rather than a local path.
func mentionsRemoteTarget(in Input) bool {
	for _, t := range in.Targets {
		if strings.Contains(t, "://") || strings.HasPrefix(t, "//") {
			return true
		}
	}
	return false
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func strconvQuote(s string) string { return "\"" + s + "\"" }
