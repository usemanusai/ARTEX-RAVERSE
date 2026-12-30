package policy

import (
	"net/http"
	"testing"
)

func TestAssessWAFVendorProfiles(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		header        http.Header
		body          string
		wantVendor    string
		wantIntercept string
	}{
		{
			name: "cloudflare challenge", status: http.StatusForbidden,
			header: http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"abc-SIN"}, "Cf-Mitigated": {"challenge"}},
			body:   "Just a moment...", wantVendor: "cloudflare", wantIntercept: WAFInterceptChallenge,
		},
		{
			name: "aws waf block", status: http.StatusForbidden,
			header: http.Header{"X-Amzn-Waf-Action": {"BLOCK"}, "X-Amz-Cf-Id": {"abc"}},
			body:   "Request blocked", wantVendor: "aws-waf", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "akamai block", status: http.StatusForbidden,
			header: http.Header{"Server": {"AkamaiGHost"}},
			body:   "Access Denied Reference #18.abc", wantVendor: "akamai", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "imperva block", status: http.StatusForbidden,
			header: http.Header{"X-Iinfo": {"abc"}, "Set-Cookie": {"visid_incap_1=abc"}},
			body:   "Request unsuccessful. Incapsula incident ID: 123", wantVendor: "imperva", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "modsecurity block", status: http.StatusNotAcceptable,
			body:       "The requested URL was rejected. Please consult with your administrator. ModSecurity",
			wantVendor: "modsecurity-crs", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "safeline block", status: http.StatusForbidden,
			body: "SafeLine WAF blocked this request", wantVendor: "safeline", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "alibaba cloud waf block", status: http.StatusForbidden,
			body: "https://waf.aliyun.com/blocked", wantVendor: "alibaba-cloud-waf", wantIntercept: WAFInterceptBlock,
		},
		{
			name: "vendor rate limit", status: http.StatusTooManyRequests,
			header: http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"abc-SIN"}},
			body:   "Cloudflare Ray ID: abc", wantVendor: "cloudflare", wantIntercept: WAFInterceptRateLimit,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := AssessWAF(WAFObservation{StatusCode: tc.status, Header: tc.header, Body: []byte(tc.body)})
			if !ok {
				t.Fatal("expected a WAF assessment")
			}
			if a.Vendor != tc.wantVendor || a.Interception != tc.wantIntercept {
				t.Fatalf("assessment=%+v, want vendor=%q interception=%q", a, tc.wantVendor, tc.wantIntercept)
			}
			if a.Confidence < 0.7 || a.PolicyVersion != WAFPolicyVersion || len(a.Signals) < 2 {
				t.Fatalf("assessment is not explainable: %+v", a)
			}
		})
	}
}

func TestAssessWAFAvoidsFalsePositives(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
		body   string
	}{
		{
			name: "ordinary application forbidden", status: http.StatusForbidden,
			header: http.Header{"Server": {"nginx"}, "Content-Type": {"application/json"}},
			body:   `{"error":"permission denied"}`,
		},
		{
			name: "normal cdn response", status: http.StatusOK,
			header: http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"abc-SIN"}},
			body:   "<html>customer site</html>",
		},
		{
			name: "waf documentation page", status: http.StatusOK,
			body: "Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, SafeLine and Alibaba Cloud WAF documentation",
		},
		{
			name: "cdn fronting an application 403", status: http.StatusForbidden,
			header: http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"abc-SIN"}},
			body:   `{"error":"application says forbidden"}`,
		},
		{
			name: "vendor action explicitly allows", status: http.StatusForbidden,
			header: http.Header{"X-Amzn-Waf-Action": {"ALLOW"}},
			body:   "application-specific forbidden response",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := AssessWAF(WAFObservation{StatusCode: tc.status, Header: tc.header, Body: []byte(tc.body)})
			if ok {
				t.Fatalf("unexpected WAF assessment: %+v", a)
			}
		})
	}
}
