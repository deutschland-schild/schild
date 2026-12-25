package impl

import "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"

func (s *WAFState) FinishedStage() hot_path.FinishedStage { return s }

// Finished counts what the rules found, for the lists of the rules and the dashboard. It does so
// at the end and not in the inspection: a request that Caddy rewrites is inspected more than
// once, and counts once.
func (s *WAFState) Finished(request hot_path.FinishedRequest) {
	if !request.WAFInspected {
		return
	}
	at := request.Facts.Start.Add(request.Duration)
	s.times.observe(request.WAFDuration, at)
	for _, key := range request.WAFRuleKeys {
		s.hits.add(key, at)
	}
}
