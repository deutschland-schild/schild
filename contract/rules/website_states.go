package rules

// WebsiteStates are the states one website sets for the rule repositories
// (contracts/website-scope.md section 3). A repository it leaves out has the state of the
// gateway.
type WebsiteStates struct {
	CRS      State `json:"crs,omitzero"`
	Crowdsec State `json:"crowdsec,omitzero"`
	Local    State `json:"local,omitzero"`
}

// IsZero reports whether the website sets none.
func (s WebsiteStates) IsZero() bool { return s == WebsiteStates{} }

// State is the state the website sets for repository, none without one.
func (s WebsiteStates) State(repository Repository) State {
	switch repository {
	case RepoCRS:
		return s.CRS
	case RepoCrowdsec:
		return s.Crowdsec
	case RepoLocal:
		return s.Local
	}
	return State{}
}

// Set sets the state of repository.
func (s *WebsiteStates) Set(repository Repository, state State) {
	switch repository {
	case RepoCRS:
		s.CRS = state
	case RepoCrowdsec:
		s.Crowdsec = state
	case RepoLocal:
		s.Local = state
	}
}

// InForce is the state of repository on the website when the gateway has the state gateway.
// A repository the gateway has off is off on every website: the one WAF instance does not
// load its rules.
func (s WebsiteStates) InForce(repository Repository, gateway State) State {
	if own := s.State(repository); gateway != StateOff && !own.IsZero() {
		return own
	}
	return gateway
}
