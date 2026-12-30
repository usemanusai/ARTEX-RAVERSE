// Package validation computes coverage and quality metrics for an authorized
// detection-validation run. It is pure: results go in, a report comes out.
package validation

// CaseResult is one case's observed outcome.
type CaseResult struct {
	CaseID    int64
	Expected  bool // true = should alert
	Observed  bool
	AlertRef  string
	Evidence  string
	LatencyMs int // -1 = unknown
}

// Report is the run-level summary. Rates are reported with their denominators so
// a "100%" based on two cases cannot be mistaken for a product-level claim.
type Report struct {
	TotalCases         int     `json:"total_cases"`
	ExecutedCases      int     `json:"executed_cases"`
	PositiveCases      int     `json:"positive_cases"`
	NegativeCases      int     `json:"negative_cases"`
	TruePositives      int     `json:"true_positives"`
	FalseNegatives     int     `json:"false_negatives"`
	TrueNegatives      int     `json:"true_negatives"`
	FalsePositives     int     `json:"false_positives"`
	DetectionRate      float64 `json:"detection_rate"`
	FalsePositiveRate  float64 `json:"false_positive_rate"`
	MissedCases        []int64 `json:"missed_cases"`
	FalsePositiveCases []int64 `json:"false_positive_cases"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
	EvidenceComplete   int     `json:"evidence_complete"`
	EvidenceRate       float64 `json:"evidence_rate"`
}

// ComputeReport summarizes a set of results.
func ComputeReport(results []CaseResult) Report {
	r := Report{TotalCases: len(results), DetectionRate: 0, FalsePositiveRate: 0}
	var latencySum float64
	var latencyN int
	for _, res := range results {
		r.ExecutedCases++
		if res.Expected {
			r.PositiveCases++
			if res.Observed {
				r.TruePositives++
			} else {
				r.FalseNegatives++
				r.MissedCases = append(r.MissedCases, res.CaseID)
			}
		} else {
			r.NegativeCases++
			if res.Observed {
				r.FalsePositives++
				r.FalsePositiveCases = append(r.FalsePositiveCases, res.CaseID)
			} else {
				r.TrueNegatives++
			}
		}
		if res.Observed {
			if res.AlertRef != "" && res.Evidence != "" {
				r.EvidenceComplete++
			}
			// Latency only counts cases that actually produced an alert; -1 means
			// the importer did not know, and averaging in a sentinel would be wrong.
			if res.LatencyMs >= 0 {
				latencySum += float64(res.LatencyMs)
				latencyN++
			}
		}
	}
	if r.PositiveCases > 0 {
		r.DetectionRate = ratio(r.TruePositives, r.PositiveCases)
	}
	if r.NegativeCases > 0 {
		r.FalsePositiveRate = ratio(r.FalsePositives, r.NegativeCases)
	}
	if latencyN > 0 {
		r.AvgLatencyMs = latencySum / float64(latencyN)
	}
	if r.ExecutedCases > 0 {
		r.EvidenceRate = ratio(r.EvidenceComplete, r.ExecutedCases)
	}
	return r
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	v := float64(n) / float64(d)
	// Four decimals is enough to compare runs without implying more precision
	// than a small case set can support.
	return float64(int(v*10000+0.5)) / 10000
}
