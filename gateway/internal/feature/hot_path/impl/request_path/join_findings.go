package request_path

import (
	"slices"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// maxCountedRules bounds the rules that one request counts for waf_repeat.
const maxCountedRules = 16

// joinFindings enters into joined what the rules found in the checks they came to a result
// in: the rules of all of them (first occurrence first, at most cm.MaxRecheckRules distinct
// ones), the highest score and the message of the last one.
func joinFindings(joined *hot_path.FinishedRequest, checks []FinishedCheck) {
	var withResult []*hot_path.FinishedRequest
	for _, check := range checks {
		if check.RulesHaveResult {
			withResult = append(withResult, check.Request)
		}
	}
	switch len(withResult) {
	case 0:
		copyFindings(joined, &hot_path.FinishedRequest{})
	case 1:
		copyFindings(joined, withResult[0])
	default:
		mergeFindings(joined, withResult)
	}
	if joined.LimitCode != "" {
		joined.WAFCountedRules = nil
	}
}

func copyFindings(to, from *hot_path.FinishedRequest) {
	to.WAFFindings, to.WAFRuleKeys, to.WAFTopRules = from.WAFFindings, from.WAFRuleKeys, from.WAFTopRules
	to.WAFBlockingRules, to.WAFCountedRules = from.WAFBlockingRules, from.WAFCountedRules
	to.WAFScore, to.WAFTopMessage = from.WAFScore, from.WAFTopMessage
}

func mergeFindings(joined *hot_path.FinishedRequest, withResult []*hot_path.FinishedRequest) {
	copyFindings(joined, &hot_path.FinishedRequest{})
	var top []string
	severity := map[string]string{}
	for _, found := range withResult {
		joined.WAFTopMessage = found.WAFTopMessage
		joined.WAFScore = max(joined.WAFScore, found.WAFScore)
		for i, key := range found.WAFRuleKeys {
			if _, seen := severity[key]; !seen && len(severity) < cm.MaxRecheckRules {
				severity[key] = found.WAFFindings[i].Severity
				joined.WAFFindings, joined.WAFRuleKeys = append(joined.WAFFindings, found.WAFFindings[i]), append(joined.WAFRuleKeys, key)
			}
		}
	}
	for _, found := range withResult {
		for _, key := range found.WAFBlockingRules {
			if _, kept := severity[key]; kept && !slices.Contains(joined.WAFBlockingRules, key) {
				joined.WAFBlockingRules = append(joined.WAFBlockingRules, key)
			}
		}
		for _, id := range found.WAFCountedRules {
			if len(joined.WAFCountedRules) < maxCountedRules && !slices.Contains(joined.WAFCountedRules, id) {
				joined.WAFCountedRules = append(joined.WAFCountedRules, id)
			}
		}
		for _, key := range found.WAFTopRules {
			if _, kept := severity[key]; kept && !slices.Contains(top, key) {
				top = append(top, key)
			}
		}
	}
	// The first three of all are among the first three of each check.
	slices.SortStableFunc(top, func(a, b string) int { return severityRank(severity[a]) - severityRank(severity[b]) })
	copy(joined.WAFTopRules[:], top)
}

var severities = []string{"critical", "error", "warning", "notice"}

// severityRank is 0 for the most severe. A rule without a severity comes last.
func severityRank(severity string) int {
	if i := slices.Index(severities, severity); i >= 0 {
		return i
	}
	return len(severities)
}
