package server

import (
	"strings"
	"testing"
)

// Each blueprint control that is off at startup gets its own warning, and a
// start with every control on stays silent.
func TestSecurityStartupWarningsCoverBlueprintControls(t *testing.T) {
	clean := SecurityPostureCheck{EgressMode: "enforce"}
	if w := SecurityStartupWarnings(clean); len(w) != 0 {
		t.Fatalf("all controls on produced warnings: %v", w)
	}

	for _, tc := range []struct {
		name  string
		check SecurityPostureCheck
		want  string
	}{
		{
			name:  "untrusted boundary off",
			check: SecurityPostureCheck{EgressMode: "enforce", UntrustedBoundaryOff: true},
			want:  "UNTRUSTED-OUTPUT BOUNDARY IS OFF",
		},
		{
			name:  "task budget unlimited",
			check: SecurityPostureCheck{EgressMode: "enforce", TaskBudgetUnlimited: true},
			want:  "NO TASK BUDGET AT STARTUP",
		},
		{
			name:  "intent budget unlimited",
			check: SecurityPostureCheck{EgressMode: "enforce", IntentBudgetUnlimited: true},
			want:  "NO INTENT BUDGET AT STARTUP",
		},
		{
			name:  "egress proxy unbound",
			check: SecurityPostureCheck{EgressMode: "enforce", EgressProxyUnbound: true},
			want:  "NO EGRESS PROXY IS BOUND AT STARTUP",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := SecurityStartupWarnings(tc.check)
			if len(warnings) != 1 || !strings.Contains(warnings[0], tc.want) {
				t.Fatalf("warnings = %v, want one containing %q", warnings, tc.want)
			}
		})
	}
}

// A failed posture read still reports the environment controls: they do not
// depend on the database.
func TestSecurityStartupWarningsReportEnvironmentControlsWithUnknownPosture(t *testing.T) {
	warnings := SecurityStartupWarnings(SecurityPostureCheck{
		EgressMode:                   "enforce",
		TargetGatePostureUnavailable: true,
		UntrustedBoundaryOff:         true,
		EgressProxyUnbound:           true,
	})
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{"UNTRUSTED-OUTPUT BOUNDARY IS OFF", "NO EGRESS PROXY IS BOUND AT STARTUP", "TARGET GATE STATUS UNKNOWN AT STARTUP"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "TARGET GATE IS OFF ON") {
		t.Errorf("unknown posture must not be reported as a count:\n%s", joined)
	}
}
