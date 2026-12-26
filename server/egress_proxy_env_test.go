package server

import (
	"strings"
	"testing"
)

func TestEgressProxyFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		want    string
		wantErr string
	}{
		{name: "unset", value: "", want: ""},
		{name: "blank", value: "   ", want: ""},
		{name: "recording proxy", value: "http://127.0.0.1:8788", want: "http://127.0.0.1:8788"},
		{name: "padded", value: "  http://127.0.0.1:8788  ", want: "http://127.0.0.1:8788"},
		{name: "socks5 residential", value: "socks5://user:pass@10.0.0.9:1080", want: "socks5://user:pass@10.0.0.9:1080"},
		{name: "unparsable", value: "127.0.0.1:8788", wantErr: "not a valid URL"},
		{name: "missing scheme", value: "//127.0.0.1:8788", wantErr: "missing a scheme"},
		{name: "unsupported scheme", value: "ftp://127.0.0.1:8788", wantErr: "unsupported proxy scheme"},
		{name: "missing host", value: "http://", wantErr: "missing a host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EgressProxyEnv, tc.value)
			got, err := egressProxyFromEnv()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s=%q: err = %v, want one containing %q", EgressProxyEnv, tc.value, err, tc.wantErr)
				}
				if !strings.Contains(err.Error(), EgressProxyEnv) {
					t.Errorf("error does not name %s: %v", EgressProxyEnv, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s=%q: unexpected error: %v", EgressProxyEnv, tc.value, err)
			}
			if got != tc.want {
				t.Errorf("%s=%q: got %q, want %q", EgressProxyEnv, tc.value, got, tc.want)
			}
		})
	}
}

// An unset or invalid declaration must never reach the store: the manager here
// has no database, so a write would panic.
func TestApplyEgressProxyEnvWithoutDeclarationIsANoOp(t *testing.T) {
	t.Setenv(EgressProxyEnv, "")
	m := &Manager{}
	if err := m.applyEgressProxyEnv(); err != nil {
		t.Fatalf("unset %s: %v", EgressProxyEnv, err)
	}
	if got := m.GlobalProxy(); got != "" {
		t.Errorf("unset %s changed the global proxy to %q", EgressProxyEnv, got)
	}
}

func TestApplyEgressProxyEnvRejectsInvalidValueBeforeSaving(t *testing.T) {
	t.Setenv(EgressProxyEnv, "not-a-proxy")
	m := &Manager{}
	err := m.applyEgressProxyEnv()
	if err == nil || !strings.Contains(err.Error(), EgressProxyEnv) {
		t.Fatalf("invalid %s: err = %v, want one naming the variable", EgressProxyEnv, err)
	}
	if got := m.GlobalProxy(); got != "" {
		t.Errorf("invalid %s changed the global proxy to %q", EgressProxyEnv, got)
	}
}
