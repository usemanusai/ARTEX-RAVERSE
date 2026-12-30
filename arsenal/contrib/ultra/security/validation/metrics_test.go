package validation

import "testing"

func TestComputeReport(t *testing.T) {
	res := []CaseResult{
		{CaseID: 1, Expected: true, Observed: true, AlertRef: "a1", Evidence: "ev", LatencyMs: 1000},
		{CaseID: 2, Expected: true, Observed: true, AlertRef: "a2", LatencyMs: 3000},                // no evidence
		{CaseID: 3, Expected: true, Observed: false},                                                // miss
		{CaseID: 4, Expected: false, Observed: false},                                               // true negative
		{CaseID: 5, Expected: false, Observed: true, AlertRef: "a5", Evidence: "ev", LatencyMs: -1}, // false positive, latency unknown
	}
	r := ComputeReport(res)
	if r.TotalCases != 5 || r.PositiveCases != 3 || r.NegativeCases != 2 {
		t.Fatalf("counts=%+v", r)
	}
	if r.TruePositives != 2 || r.FalseNegatives != 1 || r.TrueNegatives != 1 || r.FalsePositives != 1 {
		t.Fatalf("confusion=%+v", r)
	}
	if r.DetectionRate != 0.6667 {
		t.Fatalf("detection rate=%v", r.DetectionRate)
	}
	if r.FalsePositiveRate != 0.5 {
		t.Fatalf("fp rate=%v", r.FalsePositiveRate)
	}
	if len(r.MissedCases) != 1 || r.MissedCases[0] != 3 {
		t.Fatalf("missed=%v", r.MissedCases)
	}
	// Latency averages only the cases that produced an alert.
	if r.AvgLatencyMs != 2000 {
		t.Fatalf("avg latency=%v", r.AvgLatencyMs)
	}
	// Evidence completeness counts observed cases with both ref and evidence.
	if r.EvidenceComplete != 2 || r.EvidenceRate != 0.4 {
		t.Fatalf("evidence=%d rate=%v", r.EvidenceComplete, r.EvidenceRate)
	}
}

func TestComputeReportEmptyIsZeroNotNaN(t *testing.T) {
	r := ComputeReport(nil)
	if r.DetectionRate != 0 || r.FalsePositiveRate != 0 || r.EvidenceRate != 0 {
		t.Fatalf("empty report produced non-zero rates: %+v", r)
	}
}
