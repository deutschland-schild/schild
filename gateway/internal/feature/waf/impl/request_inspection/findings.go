package request_inspection

import (
	"mime"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// maxMessageBytes is what the schema of the events allows for the message of a rule.
const maxMessageBytes = 512

// findingsOf is what the hot path gets of an analysis after applyRules.
func findingsOf(a *waf.Analysis, hits []decide.Hit, r *http.Request) hot_path.InspectionFindings {
	found := hot_path.InspectionFindings{Score: a.Score, TopMessage: a.TopMsg, Hits: hits}
	if len(a.Matches) == 0 {
		return found
	}
	contentType := shapeContentType(r.Header.Get("Content-Type"))
	found.Rules, found.RuleKeys = make([]events.MatchedRule, len(a.Matches)), make([]string, len(a.Matches))
	for i := range a.Matches {
		found.Rules[i], found.RuleKeys[i] = matchedRule(&a.Matches[i], contentType), a.Matches[i].Key()
	}
	found.TopRules, found.BlockingRules, found.CountedRules = topRules(a.Matches), blockingRules(a.Matches), countedRules(a.Matches)
	return found
}

// matchedRule is a match in the type of the events: no value of the request is in it.
func matchedRule(m *waf.Match, contentType string) events.MatchedRule {
	message := redact.Text(m.Msg)
	rule := events.MatchedRule{ID: m.ID, Repository: m.Source, Msg: message[:min(len(message), maxMessageBytes)], Severity: m.Severity}
	if m.Source == waf.SourceInternal {
		rule.Repository = rules.RepoCRS.String() // the engine's own rules (200000..200099)
	}
	if m.Hub != nil {
		rule.Crowdsec = &events.CrowdsecRuleRef{Name: m.Hub.Name, Version: m.Hub.Version, Label: m.Hub.Label, CVEs: m.Hub.CVEs}
	}
	if m.Location != "" {
		rule.MatchShape = &msg.MatchShape{Location: m.Location, ContentType: contentType, LenBucket: msg.LenBucket(m.ValueLen)}
	}
	return rule
}

// blockingRules are the rule ids that caused a WAF block (rules with points
// and every non-CRS rule; a hub rule by its base id and only when it
// blocked).
func blockingRules(matches []waf.Match) (ids []string) {
	for _, m := range matches {
		if m.Source == waf.SourceCrowdsec && !m.Counts {
			continue
		}
		if m.Points > 0 || m.Source != "crs" {
			ids = append(ids, m.Key())
		}
	}
	return ids
}

// topRules keeps up to 3 distinct matched rule ids, highest severity
// first (stable within a severity), for the request ring. Exceptions are
// no findings. Allocates only for the decimal ids of CRS rules.
func topRules(ms []waf.Match) (out [3]string) {
	n := uint8(0)
	for rank := 0; rank < len(severityOrder) && n < 3; rank++ {
		for i := range ms {
			m := &ms[i]
			if m.Exception || severityRank(m.Severity) != rank {
				continue
			}
			id := m.Key()
			dup := false
			for j := uint8(0); j < n; j++ {
				dup = dup || out[j] == id
			}
			if dup {
				continue
			}
			if len(id) > 32 {
				id = id[:32]
			}
			out[n] = id
			n++
			if n == 3 {
				break
			}
		}
	}
	return out
}

var severityOrder = []string{"critical", "error", "warning", "notice", ""}

func severityRank(s string) int {
	for i, x := range severityOrder {
		if x == s {
			return i
		}
	}
	return len(severityOrder) - 1
}

var contentTypes = map[string]string{
	"application/x-www-form-urlencoded": "application/x-www-form-urlencoded", "multipart/form-data": "multipart/form-data",
	"application/json": "application/json", "application/xml": "application/xml", "text/xml": "application/xml", "text/plain": "text/plain",
}

func shapeContentType(ct string) string {
	if ct == "" {
		return "none"
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return "other"
	}
	if v, ok := contentTypes[mt]; ok {
		return v
	}
	if strings.HasSuffix(mt, "+json") {
		return "application/json"
	}
	return "other"
}
