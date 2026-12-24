package gate

import (
	"slices"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// maxCountedRules bounds the rules that one request counts for waf_repeat.
const maxCountedRules = 16

// mergeFindings returns what the rules found in the request: that of the last
// evaluation they came to a result in, with the rules of every evaluation (first
// occurrence first, at most cm.MaxRecheckRules distinct ones) and the highest
// score.
func mergeFindings(evals []evalRec) hot_path.InspectionFindings {
	var inspected []hot_path.InspectionFindings
	for _, e := range evals {
		if e.state.inspected {
			inspected = append(inspected, e.state.found)
		}
	}
	if len(inspected) == 0 {
		return hot_path.InspectionFindings{}
	}
	last := inspected[len(inspected)-1]
	if len(inspected) == 1 {
		return last
	}
	out := hot_path.InspectionFindings{TopMessage: last.TopMessage, Hits: last.Hits}
	severity := map[string]string{}
	for _, found := range inspected {
		out.Score = max(out.Score, found.Score)
		for i, key := range found.RuleKeys {
			if _, seen := severity[key]; !seen && len(severity) < cm.MaxRecheckRules {
				severity[key] = found.Rules[i].Severity
				out.Rules, out.RuleKeys = append(out.Rules, found.Rules[i]), append(out.RuleKeys, key)
			}
		}
	}
	var top []string
	for _, found := range inspected {
		for _, key := range found.BlockingRules {
			if _, kept := severity[key]; kept && !slices.Contains(out.BlockingRules, key) {
				out.BlockingRules = append(out.BlockingRules, key)
			}
		}
		for _, id := range found.CountedRules {
			if len(out.CountedRules) < maxCountedRules && !slices.Contains(out.CountedRules, id) {
				out.CountedRules = append(out.CountedRules, id)
			}
		}
		for _, key := range found.TopRules {
			if _, kept := severity[key]; kept && !slices.Contains(top, key) {
				top = append(top, key)
			}
		}
	}
	// The first three of all are among the first three of each evaluation.
	slices.SortStableFunc(top, func(a, b string) int { return severityRank(severity[a]) - severityRank(severity[b]) })
	copy(out.TopRules[:], top)
	return out
}

var severities = []string{"critical", "error", "warning", "notice"}

// severityRank is 0 for the most severe. A rule without a severity comes last.
func severityRank(severity string) int {
	if i := slices.Index(severities, severity); i >= 0 {
		return i
	}
	return len(severities)
}
