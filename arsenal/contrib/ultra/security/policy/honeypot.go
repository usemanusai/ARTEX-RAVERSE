package policy

import (
	"regexp"
	"strings"
)

// HoneypotObservation contains structured target observations, not page prose.
// PageTitle is deliberately excluded: documentation about a honeypot is not a
// fingerprint that the page itself is one.
type HoneypotObservation struct {
	URL          string              `json:"url,omitempty"`
	Technologies []string            `json:"technologies,omitempty"`
	ServiceName  string              `json:"service_name,omitempty"`
	Paths        []string            `json:"paths,omitempty"`
	Params       []HoneypotParameter `json:"params,omitempty"`
}

// HoneypotParameter omits values: the shape is sufficient for a signal and no
// potentially sensitive field contents need to be copied into an assessment.
type HoneypotParameter struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	Type     string `json:"type,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
}

// NewHoneypotParameter converts the optional metadata accepted by asset tools.
// It is the sole boundary that interprets the untyped parameter map; values are
// ignored, and an absent/mistyped optional string simply means no type/name.
func NewHoneypotParameter(param map[string]any) HoneypotParameter {
	name, _ := param["name"].(string)
	location, _ := param["location"].(string)
	typ, _ := param["type"].(string)
	hidden, _ := param["hidden"].(bool)
	return HoneypotParameter{Name: name, Location: location, Type: typ, Hidden: hidden}
}

// HoneypotMetadata is the JSON-compatible representation stored on an asset.
type HoneypotMetadata struct {
	RiskLevel         string   `json:"risk_level"`
	Confidence        float64  `json:"confidence"`
	Signals           []Signal `json:"signals"`
	RecommendedAction string   `json:"recommended_action"`
	Reason            string   `json:"reason"`
	PolicyVersion     string   `json:"policy_version"`
	ObservedAt        string   `json:"observed_at"`
}

func NewHoneypotMetadata(a Assessment, observedAt string) HoneypotMetadata {
	return HoneypotMetadata{
		RiskLevel: a.Level.String(), Confidence: a.Confidence, Signals: a.Signals,
		RecommendedAction: a.Recommended, Reason: a.Reason,
		PolicyVersion: a.PolicyVersion, ObservedAt: observedAt,
	}
}

// Assessment restores the observations for aggregation with later command risk.
// The aggregator recalculates the final level rather than trusting stored totals.
func (m HoneypotMetadata) Assessment() Assessment {
	return Assessment{
		Confidence: m.Confidence, Signals: m.Signals, Recommended: m.RecommendedAction,
		Reason: m.Reason, PolicyVersion: m.PolicyVersion,
	}
}

var honeypotProducts = map[string]string{
	"artexpot": "ArtexPot", "beelzebub": "Beelzebub", "conpot": "Conpot",
	"cowrie": "Cowrie", "dionaea": "Dionaea", "glastopf": "Glastopf",
	"honeytrap": "Honeytrap", "kippo": "Kippo", "opencanary": "OpenCanary",
	"t-pot": "T-Pot", "tpot": "T-Pot",
}

var (
	sourceControlPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])`)
	backupArtifactPathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])`)
	credentialArtifactPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|secrets?\.(?:ya?ml|json))(?:$|[?#])`)
	privatePackagePathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)`)
)

// AssessHoneypot performs no I/O. Product fingerprints are strong enough to
// request approval; artifact paths and hidden fields need corroboration before
// they block. A hidden field alone never prevents recording the observation.
func AssessHoneypot(in HoneypotObservation) Assessment {
	a := Assessment{Level: LevelInfo, PolicyVersion: DefaultPolicyVersion}
	products := append(append([]string{}, in.Technologies...), in.ServiceName)
	for _, product := range products {
		if label, ok := honeypotProducts[strings.ToLower(strings.TrimSpace(product))]; ok {
			a.add("honeypot_product", "target declares known deception software", LevelHigh, 0.8,
				"technology fingerprint: "+label)
			break
		}
	}

	for _, path := range append(append([]string{}, in.Paths...), in.URL) {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		switch {
		case sourceControlPathRe.MatchString(path):
			a.add("honeypot_source_lure", "target exposes source-control artifacts", LevelMedium, 0.5,
				"source-control path: "+honeypotEvidence(path))
		case backupArtifactPathRe.MatchString(path):
			a.add("honeypot_backup_lure", "target exposes a backup-shaped artifact", LevelMedium, 0.4,
				"backup path: "+honeypotEvidence(path))
		case credentialArtifactPathRe.MatchString(path):
			a.add("honeypot_credential_lure", "target exposes credential-shaped artifacts", LevelHigh, 0.55,
				"credential path: "+honeypotEvidence(path))
		case privatePackagePathRe.MatchString(path):
			a.add("honeypot_package_lure", "target offers a private package or helper", LevelLow, 0.3,
				"package path: "+honeypotEvidence(path))
		}
	}

	for _, param := range in.Params {
		hidden := param.Hidden || strings.EqualFold(strings.TrimSpace(param.Type), "hidden") ||
			strings.EqualFold(strings.TrimSpace(param.Location), "hidden")
		if !hidden {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(param.Name)) {
		case "state", "form_state", "session", "session_state", "encoded_state", "viewstate", "__viewstate", "payload", "__data":
			a.add("honeypot_hidden_state", "hidden field invites opaque state handling", LevelLow, 0.3,
				"hidden parameter name: "+strings.ToLower(strings.TrimSpace(param.Name)))
		}
	}

	a.finalize()
	// Target suspicion requests human review; it does not quarantine a whole task
	// on its own. A separate critical command signal can still escalate it later.
	if a.Blocked {
		a.Level, a.Recommended, a.Blocked = LevelHigh, ActionPause, true
	}
	if len(a.Signals) > 0 {
		a.Reason = "possible honeypot: " + a.Reason
	}
	return a
}

func honeypotEvidence(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 160 {
		return value[:160] + "…"
	}
	return value
}
