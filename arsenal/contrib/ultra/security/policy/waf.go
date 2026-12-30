package policy

import (
	"math"
	"net/http"
	"strconv"
	"strings"
)

// WAFPolicyVersion changes whenever the passive fingerprint set or thresholds
// change, so stored traffic evidence remains explainable after an upgrade.
const WAFPolicyVersion = "waf-passive-v1"

const maxWAFBodyScan = 64 * 1024

const (
	WAFInterceptBlock     = "block"
	WAFInterceptChallenge = "challenge"
	WAFInterceptRateLimit = "rate_limit"
)

// WAFObservation is one already-received HTTP response. The detector performs
// no I/O and scans only a bounded prefix of the body.
type WAFObservation struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// WAFSignal records a fixed fingerprint or status observation. Dynamic header
// values and response text are deliberately not copied into evidence.
type WAFSignal struct {
	ID       string  `json:"id"`
	Evidence string  `json:"evidence"`
	Weight   float64 `json:"weight"`
}

// WAFAssessment is the explainable passive classification stored next to a
// captured exchange and returned by the traffic API.
type WAFAssessment struct {
	Vendor        string      `json:"vendor"`
	VendorName    string      `json:"vendor_name"`
	Confidence    float64     `json:"confidence"`
	Interception  string      `json:"interception"`
	Signals       []WAFSignal `json:"signals"`
	PolicyVersion string      `json:"policy_version"`
}

type wafHeaderRule struct {
	name     string
	contains string
	identity bool
	action   bool
}

type wafCookieRule struct {
	prefix string
}

type wafBodyRule struct {
	needle           string
	challenge        bool
	requiresIdentity bool
}

type wafVendorRule struct {
	id      string
	name    string
	headers []wafHeaderRule
	cookies []wafCookieRule
	body    []wafBodyRule
}

var wafVendorRules = []wafVendorRule{
	{
		id: "cloudflare", name: "Cloudflare",
		headers: []wafHeaderRule{
			{name: "server", contains: "cloudflare", identity: true},
			{name: "cf-ray", identity: true},
			{name: "cf-mitigated", contains: "block", action: true},
			{name: "cf-mitigated", contains: "challenge", action: true},
		},
		cookies: []wafCookieRule{{prefix: "__cf_bm="}, {prefix: "cf_clearance="}},
		body: []wafBodyRule{
			{needle: "attention required! | cloudflare"},
			{needle: "just a moment...", challenge: true},
			{needle: "/cdn-cgi/challenge-platform/", challenge: true},
			{needle: "cloudflare ray id"},
		},
	},
	{
		id: "aws-waf", name: "AWS WAF",
		headers: []wafHeaderRule{
			{name: "x-amzn-requestid", identity: true},
			{name: "x-amz-cf-id", identity: true},
			{name: "x-amzn-waf-action", contains: "block", action: true},
			{name: "x-amzn-waf-action", contains: "challenge", action: true},
			{name: "x-amzn-waf-action", contains: "captcha", action: true},
			{name: "x-aws-waf-token", identity: true},
		},
		body: []wafBodyRule{
			{needle: "request blocked by aws waf"},
			{needle: "blocked by aws waf"},
			{needle: "the request could not be satisfied", requiresIdentity: true},
			{needle: "request blocked", requiresIdentity: true},
		},
	},
	{
		id: "akamai", name: "Akamai",
		headers: []wafHeaderRule{
			{name: "server", contains: "akamaighost", identity: true},
			{name: "akamai-grn", identity: true},
			{name: "x-akamai-request-id", identity: true},
		},
		body: []wafBodyRule{
			{needle: "requested url was rejected by akamai"},
			{needle: "access denied reference #", requiresIdentity: true},
		},
	},
	{
		id: "imperva", name: "Imperva",
		headers: []wafHeaderRule{
			{name: "x-iinfo", identity: true},
			{name: "x-cdn", contains: "incapsula", identity: true},
		},
		cookies: []wafCookieRule{{prefix: "visid_incap_"}, {prefix: "incap_ses_"}},
		body: []wafBodyRule{
			{needle: "incapsula incident id"},
			{needle: "_incapsula_resource"},
			{needle: "request unsuccessful. incapsula"},
		},
	},
	{
		id: "modsecurity-crs", name: "ModSecurity / CRS",
		headers: []wafHeaderRule{{name: "x-mod-security", identity: true}},
		body: []wafBodyRule{
			{needle: "modsecurity"},
			{needle: "mod_security"},
			{needle: "the requested url was rejected. please consult with your administrator"},
		},
	},
	{
		id: "safeline", name: "SafeLine / 雷池",
		headers: []wafHeaderRule{{name: "x-safeline-waf", identity: true}},
		body: []wafBodyRule{
			{needle: "safeline waf"},
			{needle: "safeline", requiresIdentity: true},
			{needle: "雷池", requiresIdentity: true},
		},
	},
	{
		id: "alibaba-cloud-waf", name: "Alibaba Cloud WAF",
		headers: []wafHeaderRule{
			{name: "x-waf-event-id", identity: true},
			{name: "x-waf-request-id", identity: true},
		},
		body: []wafBodyRule{
			{needle: "waf.aliyun.com"},
			{needle: "aliyun_waf"},
			{needle: "阿里云 web 应用防火墙"},
		},
	},
}

// AssessWAF classifies only responses that look like an interception or
// challenge. CDN headers on an ordinary 200 response, a generic application
// 403, and documentation pages that merely mention a WAF product do not match.
func AssessWAF(in WAFObservation) (WAFAssessment, bool) {
	if !wafBlockingStatus(in.StatusCode) {
		return WAFAssessment{}, false
	}
	rawBody := in.Body
	if len(rawBody) > maxWAFBodyScan {
		rawBody = rawBody[:maxWAFBodyScan]
	}
	body := strings.ToLower(string(rawBody))

	var best WAFAssessment
	for _, rule := range wafVendorRules {
		candidate, ok := assessWAFVendor(in, body, rule)
		if !ok {
			continue
		}
		if candidate.Confidence > best.Confidence {
			best = candidate
		}
	}
	if best.Confidence == 0 {
		return WAFAssessment{}, false
	}
	return best, true
}

func assessWAFVendor(in WAFObservation, body string, rule wafVendorRule) (WAFAssessment, bool) {
	identity := make([]WAFSignal, 0, len(rule.headers)+len(rule.cookies))
	actions := make([]WAFSignal, 0, len(rule.body)+1)
	challenge := false

	for _, headerRule := range rule.headers {
		values := in.Header.Values(headerRule.name)
		if len(values) == 0 {
			continue
		}
		matched := false
		for _, value := range values {
			if headerRule.contains == "" || strings.Contains(strings.ToLower(value), headerRule.contains) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		signal := WAFSignal{
			ID:       "waf_" + rule.id + "_header_" + headerRule.name,
			Evidence: "response header " + headerRule.name + " matches the vendor profile",
		}
		if headerRule.identity {
			signal.Weight = 0.15
			identity = append(identity, signal)
		}
		if headerRule.action {
			signal.Weight = 0.55
			signal.Evidence = "response header " + headerRule.name + " indicates an interception action"
			actions = append(actions, signal)
			for _, value := range values {
				lower := strings.ToLower(value)
				if strings.Contains(lower, "challenge") || strings.Contains(lower, "captcha") {
					challenge = true
				}
			}
		}
	}

	cookieText := strings.ToLower(strings.Join(in.Header.Values("Set-Cookie"), "\n"))
	for _, cookieRule := range rule.cookies {
		if !strings.Contains(cookieText, cookieRule.prefix) {
			continue
		}
		identity = append(identity, WAFSignal{
			ID:       "waf_" + rule.id + "_cookie_" + strings.TrimRight(cookieRule.prefix, "="),
			Evidence: "response cookie matches the vendor profile",
			Weight:   0.15,
		})
	}

	for _, bodyRule := range rule.body {
		if !strings.Contains(body, bodyRule.needle) {
			continue
		}
		if bodyRule.requiresIdentity && len(identity) == 0 {
			continue
		}
		actions = append(actions, WAFSignal{
			ID:       "waf_" + rule.id + "_body_" + wafSignalKey(bodyRule.needle),
			Evidence: "response body contains a fixed WAF interception signature",
			Weight:   0.55,
		})
		if bodyRule.challenge {
			challenge = true
		}
	}
	if len(actions) == 0 {
		return WAFAssessment{}, false
	}

	signals := append(append([]WAFSignal{}, identity...), actions...)
	signals = append(signals, WAFSignal{
		ID:       "waf_intercept_status",
		Evidence: "HTTP " + strconv.Itoa(in.StatusCode) + " interception response",
		Weight:   0.15,
	})
	score := 0.0
	for _, signal := range signals {
		score += signal.Weight
	}
	if challenge {
		score += 0.10
	}
	score = math.Min(0.99, math.Round(score*100)/100)

	interception := WAFInterceptBlock
	if in.StatusCode == http.StatusTooManyRequests {
		interception = WAFInterceptRateLimit
	} else if challenge {
		interception = WAFInterceptChallenge
	}
	return WAFAssessment{
		Vendor:        rule.id,
		VendorName:    rule.name,
		Confidence:    score,
		Interception:  interception,
		Signals:       dedupeWAFSignals(signals),
		PolicyVersion: WAFPolicyVersion,
	}, true
}

func wafBlockingStatus(code int) bool {
	switch code {
	case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotAcceptable,
		http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons, http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

func wafSignalKey(value string) string {
	replacer := strings.NewReplacer(" ", "_", "/", "_", ".", "_", "#", "_", "!", "")
	return strings.Trim(replacer.Replace(value), "_")
}

func dedupeWAFSignals(signals []WAFSignal) []WAFSignal {
	out := make([]WAFSignal, 0, len(signals))
	seen := make(map[string]struct{}, len(signals))
	for _, signal := range signals {
		if _, ok := seen[signal.ID]; ok {
			continue
		}
		seen[signal.ID] = struct{}{}
		out = append(out, signal)
	}
	return out
}
