package waf

import (
	"strconv"

	"github.com/deutschland-schild/schild/contract/rules"
)

// Match is one analysed rule match.
type Match struct {
	ID         int
	Source     string   // crs | local | internal | crowdsec
	Hub        *HubRule // only with source crowdsec
	Msg        string
	Severity   string // critical | error | warning | notice | ""
	Points     int
	Tags       []string
	Location   string // matchShape location, "" when not representable
	ValueLen   int
	Disruptive bool
	Exception  bool // a local exception (LocalRuleKind), not a finding
	// Counts: the match may feed behaviour counters (waf_repeat, request
	// shapes). Set by the gate from contract/rules: a crowdsec match only when
	// it really blocked, a crs or local match unless its repository detects.
	Counts bool
}

// HubRule is one CrowdSec Hub rule of repository crowdsec loaded into the WAF
// (FEAT-02). It is the same for every AND-group: group g has the SecRule id
// BaseID+g.
type HubRule struct {
	Name    string
	Version string
	Label   string   // third-party text
	CVEs    []string // at most the 16 of the event schema
	BaseID  int
	Groups  []string // validated SecLang (contract/crowdsec, hub profile), one per group
}

// Match sources: the repositories, and internal for the built-in rules
// of the engine (200000..200099).
const (
	SourceCRS      = rules.RepoCRS
	SourceLocal    = rules.RepoLocal
	SourceCrowdsec = rules.RepoCrowdsec
	SourceInternal = "internal"
)

// Key is the id of a match in rule lists and counters: the base id of a hub
// rule (the same for all its groups), else the SecRule id.
func (m *Match) Key() string {
	if m.Hub != nil {
		return m.Hub.Key()
	}
	return strconv.Itoa(m.ID)
}

// Key is the stable id of the rule in rule lists, counters and decision
// sources: the base id, the same for every group, image and update.
func (r *HubRule) Key() string { return strconv.Itoa(r.BaseID) }
