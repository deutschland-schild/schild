package request_path

// drawIncident sets the incident number of a request blocked by the WAF or
// a request limit (ADR-0011 aggregation).
func (s *requestState) drawIncident() {
	rules, limitCode := s.WAFBlockingRules, ""
	if s.limit != nil {
		rules, limitCode = nil, s.limit.Code
	}
	s.Incident, s.IncidentJoined = s.mods.Events.DrawIncident(s.Facts.Client, rules, limitCode, s.Facts.Start)
}
