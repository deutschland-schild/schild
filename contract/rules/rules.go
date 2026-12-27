// Package rules is the contract of the rule repositories of the gateway (D73):
// the one vocabulary of repositories and rules, and the one pure function that
// says what a rule does right now (Compute) and what a matched rule does to one
// request (Apply). Every repository (OWASP CRS, CrowdSec Hub, the operator's
// rules.d) uses the same function, in the gate, both APIs and the rule lists.
// contracts/tools/crosscheck.py implements the same rules independently; the
// rule-effect vectors keep both in step.
package rules

import (
	"github.com/deutschland-schild/schild/contract/allow"

	"github.com/deutschland-schild/schild/contract/author"
)

// DefaultEnforcementMode is the mode of a repository that neither the config nor the
// settings overlay set: crs and local block, crowdsec detects.
func DefaultEnforcementMode(repository Repository) EnforcementMode {
	if repository == RepoCrowdsec {
		return EnforcementDetect
	}
	return EnforcementBlock
}

// The two values of the mode input (D89): there is no protection mode to set.
// observe is the dry run of the test profile, in which nothing blocks;
// autoblock is every other gateway, where the repository modes decide.
const (
	ModeObserve   = "observe"
	ModeAutoblock = "autoblock"
)

// Input is one rule of one repository at one moment.
type Input struct {
	Mode            string          // observe (test profile) | autoblock
	EnforcementMode EnforcementMode // of the repository
	Origin          Origin
	Disabled        bool
	DisabledBy      author.Kind // config | dashboard | agent, with Disabled
	// SettlingUntil is the unix second an update has settled (0: none).
	SettlingUntil int64
	Now           int64
}

// Rule is what a rule does right now: the same for every request.
type Rule struct {
	Status     Status      `json:"status"`
	Effect     Effect      `json:"effect"`
	LimitedBy  Limit       `json:"limited_by,omitzero"`
	DisabledBy author.Kind `json:"disabled_by,omitzero"`
}

// Compute is the one function of status and effect. The repository mode
// comes first (off loads nothing, detect never blocks), then what holds an
// update back (settling_s, D89: no approvals), then the test profile (observe
// only logs what it would block). A disabled rule does nothing in any mode.
func Compute(in Input) Rule {
	var r Rule
	switch {
	case in.Disabled:
		r.Status, r.DisabledBy = StatusDisabled, in.DisabledBy
		if r.DisabledBy.IsZero() {
			r.DisabledBy = author.Dashboard
		}
	case in.Origin == OriginUpdate && in.Mode != ModeObserve && in.Now < in.SettlingUntil:
		r.Status = StatusSettling
	default:
		r.Status = StatusActive
	}
	switch {
	case r.Status == StatusDisabled, in.EnforcementMode == EnforcementOff:
		r.Effect = EffectOff
	case in.EnforcementMode == EnforcementDetect:
		r.Effect, r.LimitedBy = EffectDetect, LimitRepositoryDetect
	case r.Status == StatusSettling:
		r.Effect, r.LimitedBy = EffectDetect, LimitSettling
	case in.Mode == ModeObserve:
		r.Effect, r.LimitedBy = EffectWouldBlock, LimitGatewayObserve
	default:
		r.Effect = EffectBlock
	}
	return r
}

// Why a would_block request was passed.
const (
	WouldBlockGatewayObserve = "gateway_observe"
	WouldBlockSiteObserve    = "site_observe"
	WouldBlockAllowlist      = "allowlist"
	// D90: a source on detect (Erkennen) or an update that still settles
	// shows as "Erkannt", like every other match that was held back.
	WouldBlockSourceDetect = "source_detect"
	WouldBlockSettling     = "settling"
)

// Request is what one request adds to the effect of a rule.
type Request struct {
	SiteMode string // "" | observe: the website is set to observe
	Allow    allow.Level
	Excepted bool // an unblock excepts this client from the rule's source
}

// Action is the verdict for one matched rule on one request.
type Action struct {
	Action           Verdict `json:"action"`
	Outcome          string  `json:"outcome"`
	Reason           Limit   `json:"reason,omitzero"`
	WouldBlockReason string  `json:"would_block_reason,omitempty"`
	// CountsAsHit is true only for a block that happened: nothing else may
	// feed a behaviour counter, or a rule that only detects could lead to a
	// block indirectly.
	CountsAsHit bool `json:"counts_as_hit"`
}

// Apply decides what a matched rule with effect r does to one request. The
// CRS blocks by anomaly score: its rules come here as one, with the effect of
// their repository, when the score reached the threshold.
func Apply(r Rule, q Request) Action {
	switch {
	case q.Allow == allow.BypassWAF, r.Effect == EffectOff:
		return Action{Action: VerdictNone, Outcome: "passed"}
	case r.Effect == EffectDetect:
		wb := WouldBlockSourceDetect
		if r.LimitedBy == LimitSettling {
			wb = WouldBlockSettling
		}
		return Action{Action: VerdictWouldBlock, Outcome: "would_block", Reason: r.LimitedBy, WouldBlockReason: wb}
	case q.Excepted:
		return Action{Action: VerdictExcepted, Outcome: "logged"}
	case r.Effect == EffectWouldBlock:
		return Action{Action: VerdictWouldBlock, Outcome: "would_block", WouldBlockReason: WouldBlockGatewayObserve}
	case q.SiteMode == ModeObserve:
		return Action{Action: VerdictWouldBlock, Outcome: "would_block", WouldBlockReason: WouldBlockSiteObserve}
	case q.Allow == allow.NoBlock:
		return Action{Action: VerdictWouldBlock, Outcome: "would_block", WouldBlockReason: WouldBlockAllowlist}
	}
	return Action{Action: VerdictBlock, Outcome: "blocked", CountsAsHit: true}
}

// RepositoryEffect says what a repository does on this gateway right now: its
// mode after the test profile. Settling rules are counted, not in here: they
// are rules, not the repository.
type RepositoryEffect struct {
	Effect    Effect `json:"effect"`
	LimitedBy Limit  `json:"limited_by,omitzero"`
}

// EffectOfRepository computes effect and limited_by of a repository.
func EffectOfRepository(enforcementMode EnforcementMode, mode string) RepositoryEffect {
	switch {
	case enforcementMode != EnforcementBlock:
		return RepositoryEffect{Effect: effectOf(enforcementMode)}
	case mode == ModeObserve:
		return RepositoryEffect{Effect: EffectWouldBlock, LimitedBy: LimitGatewayObserve}
	}
	return RepositoryEffect{Effect: EffectBlock}
}

// effectOf is the effect of a repository that never blocks: that of its mode.
func effectOf(mode EnforcementMode) Effect {
	if mode == EnforcementDetect {
		return EffectDetect
	}
	return EffectOff
}

// Switch is one evaluation of a repository's mode.
type Switch struct {
	EnforcementMode EnforcementMode `json:"enforcement_mode"`
	Source          author.Kind     `json:"source"`  // default | config | dashboard | agent
	Changed         bool            `json:"changed"` // the effective mode changed: write the change history
	Rebuild         bool            `json:"rebuild"` // off against the others: the WAF is built again
	Differs         bool            `json:"differs"` // the mode in force is another one than without the overlay
	Refused         bool            `json:"refused"` // the config has a mode, so nobody can set another one
}

// EffectiveEnforcementMode resolves the mode of a repository. A mode in the config is fixed: what
// was set in the dashboard or by an agent (the overlay) counts only without one. overlayBy
// is author.Dashboard or author.Agent; "" counts as the dashboard.
func EffectiveEnforcementMode(repository Repository, config, overlay EnforcementMode, overlayBy author.Kind) (EnforcementMode, author.Kind) {
	switch {
	case !config.IsZero():
		return config, author.Config
	case !overlay.IsZero() && overlayBy == author.Agent:
		return overlay, author.Agent
	case !overlay.IsZero():
		return overlay, author.Dashboard
	}
	return DefaultEnforcementMode(repository), author.Default
}

// ApplySwitch computes the mode after a change by actor (author.Dashboard or
// author.Agent; "" counts as the dashboard). A request against a mode in the config is refused and
// changes nothing. Without a requested mode the overlay stays and who
// set it, reset drops both. No password on any transition. A rebuild is
// needed only when the rules load or unload (off against the others): detect
// and block run the same instance.
func ApplySwitch(repository Repository, config, overlay EnforcementMode, overlayBy author.Kind, requested EnforcementMode, actor author.Kind, reset bool) Switch {
	before, _ := EffectiveEnforcementMode(repository, config, overlay, overlayBy)
	refused := !reset && !requested.IsZero() && !config.IsZero()
	if reset {
		overlay, overlayBy = EnforcementMode{}, author.Kind{}
	} else if !requested.IsZero() && !refused {
		overlay, overlayBy = requested, actor
	}
	after, src := EffectiveEnforcementMode(repository, config, overlay, overlayBy)
	cfg := config
	if cfg.IsZero() {
		cfg = DefaultEnforcementMode(repository)
	}
	return Switch{EnforcementMode: after, Source: src, Changed: before != after,
		Rebuild: (before == EnforcementOff) != (after == EnforcementOff), Differs: !overlay.IsZero() && after != cfg, Refused: refused}
}
