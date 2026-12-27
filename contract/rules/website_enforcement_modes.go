package rules

// WebsiteEnforcementModes are the states one website sets for the rule repositories
// (contracts/website-scope.md section 3). A repository it leaves out has the state of the
// gateway.
type WebsiteEnforcementModes struct {
	CRS      EnforcementMode `json:"crs,omitzero"`
	Crowdsec EnforcementMode `json:"crowdsec,omitzero"`
	Local    EnforcementMode `json:"local,omitzero"`
}

// IsZero reports whether the website sets none.
func (s WebsiteEnforcementModes) IsZero() bool { return s == WebsiteEnforcementModes{} }

// State is the state the website sets for repository, none without one.
func (s WebsiteEnforcementModes) State(repository Repository) EnforcementMode {
	switch repository {
	case RepoCRS:
		return s.CRS
	case RepoCrowdsec:
		return s.Crowdsec
	case RepoLocal:
		return s.Local
	}
	return EnforcementMode{}
}

// Set sets the state of repository.
func (s *WebsiteEnforcementModes) Set(repository Repository, state EnforcementMode) {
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
func (s WebsiteEnforcementModes) InForce(repository Repository, gateway EnforcementMode) EnforcementMode {
	if own := s.State(repository); gateway != EnforcementOff && !own.IsZero() {
		return own
	}
	return gateway
}
