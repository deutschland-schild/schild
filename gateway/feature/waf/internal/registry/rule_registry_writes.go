package registry

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/engine"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
)

// ---------------------------------------------------------------- writes

// emitSwitched logs the switch and writes schild.rule.repository_switched.v1
// when the mode changed.
func (r *RuleRegistry) emitSwitched(id rules.Repository, before rules.EnforcementMode, sw rules.Switch, a ruleset.Actor, reset bool, now time.Time) {
	if !sw.Changed {
		return
	}
	r.log().Info("rule repository mode changed", "repository", id, "from", before, "to", sw.EnforcementMode, "actor", a.Kind, "token", a.TokenID)
	ev := events.RepositorySwitched{Repository: id.String(), From: before.String(), To: sw.EnforcementMode.String(), Actor: a.Kind, ModeSource: sw.Source, Reset: reset}
	if a.Kind == author.Agent {
		ev.TokenID, ev.TokenLabel = a.TokenID, a.Label
	}
	if r.options.Events != nil {
		r.options.Events.Emit(events.RuleRepositorySwitched, now, ev, event_log.Index{Summary: id.String() + " rules " + before.String() + " to " + sw.EnforcementMode.String()})
	}
}

// applyEnforcementMode makes the new mode effective: crowdsec changes its set through
// the hub source, crs and local build the WAF again when the mode needs it.
// A rebuild that fails leaves the mode standing and the running rules until
// the next change.
func (r *RuleRegistry) applyEnforcementMode(ctx context.Context, id rules.Repository, mode rules.EnforcementMode, rebuild bool) {
	if id == rules.RepoCrowdsec {
		if err := r.crowdsec.source.ApplyEnforcementMode(ctx, rebuild); err != nil {
			r.log().Error("crowdsec mode: WAF not rebuilt", "mode", mode, "err", err)
		}
		return
	}
	if !rebuild {
		return
	}
	if err := r.rebuild(id); err != nil {
		r.log().Error("rule repository mode: WAF not rebuilt", "repository", id, "mode", mode, "err", err)
	}
}

// SetEnforcementMode sets the mode of a repository, unless the config does (ruleset.ErrSetInConfig), or drops the value set in the
// dashboard or through the agent API with reset. No password on any
// transition. off against the others rebuilds the WAF; detect against block
// changes only the decision.
func (r *RuleRegistry) SetEnforcementMode(ctx context.Context, id rules.Repository, mode rules.EnforcementMode, reset bool, a ruleset.Actor) (ruleset.RepositoryView, error) {
	x := r.repository(id)
	if x == nil {
		return ruleset.RepositoryView{}, ruleset.ErrNotFound
	}
	if !reset && mode.IsZero() {
		return ruleset.RepositoryView{}, ruleset.ErrInvalid
	}
	r.writeLock.Lock()
	defer r.writeLock.Unlock()
	base, overlay := r.settings.inForce().modes(id)
	owner := r.settings.owners(ctx)[id.String()]
	before, _ := rules.EffectiveEnforcementMode(id, base, overlay, owner.By)
	sw := rules.ApplySwitch(id, base, overlay, owner.By, mode, a.Kind, reset)
	if sw.Refused {
		return ruleset.RepositoryView{}, ruleset.ErrSetInConfig
	}
	now := r.now()
	o := ruleset.Owner{}
	if !reset {
		o = ruleset.Owner{By: a.Kind, At: msg.FormatTime(now), TokenID: a.TokenID, Label: a.Label}
	}
	if err := r.settings.setEnforcementMode(ctx, id, mode, reset, o); err != nil {
		return ruleset.RepositoryView{}, err
	}
	if id == rules.RepoCRS && r.metrics != nil {
		r.metrics.BaselineProtection.Set(baselineProtection(r.EnforcementMode(id)))
	}
	r.emitSwitched(id, before, sw, a, reset, now)
	r.applyEnforcementMode(ctx, id, sw.EnforcementMode, sw.Rebuild)
	return r.view(x, r.options.Mode(), r.now()), nil
}

// baselineProtection is the metric that says whether the CRS runs.
func baselineProtection(crsMode rules.EnforcementMode) float64 {
	if crsMode == rules.EnforcementOff {
		return 0
	}
	return 1
}

// SetCRSSettings sets the paranoia level and the blocking threshold of the
// CRS from the dashboard (FEAT-02). The values replace what was set before, a
// zero falls back to the built-in default. A value of the config cannot be changed
// (ruleset.ErrSetInConfig). A change builds the
// WAF again next to the running one; a build that fails leaves the running
// rules until the next change, as for a mode.
func (r *RuleRegistry) SetCRSSettings(ctx context.Context, id rules.Repository, s ruleset.CRSSettings) (ruleset.RepositoryView, error) {
	x := r.repository(id)
	if x == nil {
		return ruleset.RepositoryView{}, ruleset.ErrNotFound
	}
	if id != rules.RepoCRS {
		return ruleset.RepositoryView{}, ruleset.ErrNotSupported
	}
	r.writeLock.Lock()
	defer r.writeLock.Unlock()
	if r.settings.setInConfig(s) {
		return ruleset.RepositoryView{}, ruleset.ErrSetInConfig
	}
	before := r.CRSSettings()
	if err := r.settings.setCRS(ctx, s); err != nil {
		return ruleset.RepositoryView{}, err
	}
	after := r.CRSSettings()
	if before != after {
		r.log().Info("CRS settings changed in the dashboard", "paranoia_level", after.ParanoiaLevel, "inbound_anomaly_threshold", after.InboundAnomalyThreshold,
			"paranoia_level_before", before.ParanoiaLevel, "inbound_anomaly_threshold_before", before.InboundAnomalyThreshold)
		if r.EnforcementMode(id) != rules.EnforcementOff {
			if err := r.rebuild(id); err != nil {
				r.log().Error("CRS settings: WAF not rebuilt", "err", err)
			}
		}
	}
	return r.view(x, r.options.Mode(), r.now()), nil
}

// Reload takes what another node of the group changed (ADR-0010): the
// disabled rules from the store and the modes and CRS settings of the
// configuration, and builds the rules again. A build that fails leaves the
// running rules.
func (r *RuleRegistry) Reload(ctx context.Context) error {
	r.writeLock.Lock()
	defer r.writeLock.Unlock()
	ds, err := r.stored.all(ctx)
	if err != nil {
		return err
	}
	r.replaceDecisions(ds)
	var first error
	for _, id := range []rules.Repository{rules.RepoCRS, rules.RepoLocal} {
		if err := r.rebuild(id); err != nil && first == nil {
			first = err
		}
	}
	if err := r.crowdsec.source.ApplyEnforcementMode(ctx, true); err != nil && first == nil {
		first = err
	}
	return first
}

// replaceDecisions takes the disabled rules of the store and drops every
// decision it does not hold any more (ADR-0004: only disabled, approvals stored
// before mean nothing).
func (r *RuleRegistry) replaceDecisions(ds []ruleDecision) {
	r.decisionsLock.Lock()
	defer r.decisionsLock.Unlock()
	r.decisions = map[string]map[string]ruleDecision{}
	for _, d := range ds {
		if d.Kind == ruleset.DecisionDisabled {
			r.setDecision(d)
		}
	}
}

// rebuild builds crs or local again with their mode and disabled rules.
func (r *RuleRegistry) rebuild(id rules.Repository) error {
	mode := r.EnforcementMode(id)
	var change func(*engine.Config)
	switch id {
	case rules.RepoCRS:
		disabled := r.removeIDs(id, nil)
		change = func(cfg *engine.Config) { r.crs.Apply(cfg, mode, disabled) }
	case rules.RepoLocal:
		set := r.local.current()
		disabled := r.removeIDs(id, r.local.idsOf(set))
		change = func(cfg *engine.Config) { r.local.Apply(cfg, mode, disabled) }
	default:
		return nil
	}
	_, err := r.options.Composer.rebuild(change)
	return err
}

// Sync loads what the repository's source has now: crowdsec checks the hub,
// local reads rules.d. crs: ruleset.ErrNotSupported.
func (r *RuleRegistry) Sync(ctx context.Context, id rules.Repository) (ruleset.SyncResult, error) {
	x := r.repository(id)
	if x == nil {
		return ruleset.SyncResult{}, ruleset.ErrNotFound
	}
	return x.Sync(ctx)
}

// Reset goes back to what the image shipped: crowdsec only.
func (r *RuleRegistry) Reset(ctx context.Context, id rules.Repository) error {
	x := r.repository(id)
	if x == nil {
		return ruleset.ErrNotFound
	}
	return x.Reset(ctx)
}

// SetDisabled disables or enables one rule. crs and local are rebuilt
// without it before this returns; a crowdsec rule stops at once. A rule
// disabled in the config cannot be enabled here (ruleset.ErrConfigLimit). Asking for
// what is already so changes nothing and writes no event.
func (r *RuleRegistry) SetDisabled(ctx context.Context, repository rules.Repository, id string, disabled bool, note string, a ruleset.Actor) (ruleset.RuleDetail, error) {
	e, ok := r.findRule(repository, id)
	if !ok {
		return ruleset.RuleDetail{}, ruleset.ErrNotFound
	}
	r.writeLock.Lock()
	defer r.writeLock.Unlock()
	in := r.facts(repository, e)
	now := r.now()
	switch {
	case disabled == in.Disabled:
		return r.Rule(repository, id)
	case !disabled && in.DisabledBy == author.Config:
		return ruleset.RuleDetail{}, ruleset.ErrConfigLimit
	}
	d := ruleDecision{Repository: repository.String(), Rule: id, Kind: ruleset.DecisionDisabled, By: a.Kind, TokenID: a.TokenID, TokenLabel: a.Label, Note: note, At: now}
	old, had := r.decision(repository, id, ruleset.DecisionDisabled)
	keep := func(on bool, x ruleDecision) { r.keepDecision(repository, id, on, x) }
	apply := func() error { return r.applyDisabled(repository) }
	// The decision is stored once the WAF is built with it: a change that
	// fails is stored nowhere, so whoever listens to the store (the audit
	// log) hears of a change that stands and of no other.
	keep(disabled, d)
	if err := apply(); err != nil {
		// The WAF did not build: take the decision back.
		keep(had, old)
		return ruleset.RuleDetail{}, err
	}
	if err := r.storeDecision(ctx, repository, id, d, disabled); err != nil {
		keep(had, old)
		if berr := apply(); berr != nil {
			return ruleset.RuleDetail{}, errors.Join(err, berr)
		}
		return ruleset.RuleDetail{}, err
	}
	r.emitDisabled(repository, id, e.Name, disabled, note, a, now)
	return r.Rule(repository, id)
}

// keepDecision puts the decision on (d) or drops it again in memory only:
// the caller writes the store once the WAF stands.
func (r *RuleRegistry) keepDecision(repository rules.Repository, id string, on bool, d ruleDecision) {
	r.decisionsLock.Lock()
	defer r.decisionsLock.Unlock()
	if on {
		r.setDecision(d)
		return
	}
	r.dropDecision(repository, id, ruleset.DecisionDisabled)
}

// applyDisabled makes a decision on one rule effective: crowdsec refreshes
// its set, crs and local build the WAF again.
func (r *RuleRegistry) applyDisabled(repository rules.Repository) error {
	if repository == rules.RepoCrowdsec {
		r.crowdsec.source.Refresh()
		return nil
	}
	return r.rebuild(repository)
}

// storeDecision writes or drops the decision of one rule in the store.
func (r *RuleRegistry) storeDecision(ctx context.Context, repository rules.Repository, id string, d ruleDecision, disabled bool) error {
	if disabled {
		return r.stored.put(ctx, d)
	}
	return r.stored.delete(ctx, repository.String(), id, ruleset.DecisionDisabled)
}

// emitDisabled logs the change and writes schild.rule.rule_disabled.v1 or
// schild.rule.rule_enabled.v1.
func (r *RuleRegistry) emitDisabled(repository rules.Repository, id, name string, disabled bool, note string, a ruleset.Actor, now time.Time) {
	typ, verb := events.RuleEnabled, "enabled"
	if disabled {
		typ, verb = events.RuleDisabled, "disabled"
	}
	ev := events.RuleDisabledChange{Repository: repository.String(), Rule: id, Name: name, Actor: a.Kind, Note: note}
	if a.Kind == author.Agent {
		ev.TokenID, ev.TokenLabel = a.TokenID, a.Label
	}
	r.log().Info("rule "+verb, "repository", repository, "rule", id, "actor", a.Kind, "token", a.TokenID)
	if r.options.Events != nil {
		r.options.Events.Emit(typ, now, ev, event_log.Index{Summary: repository.String() + " rule " + id + " " + verb})
	}
}

// emitUpdated writes schild.rule.repository_updated.v1 with lists of at most
// 100 entries.
func (r *RuleRegistry) emitUpdated(now time.Time, ev events.RepositoryUpdated, added, changed, removed []string, summary string) {
	if r.options.Events == nil {
		return
	}
	cut := func(x []string) []string {
		if len(x) > 100 {
			ev.Truncated = true
			return x[:100]
		}
		return x
	}
	ev.Added, ev.Changed, ev.Removed = cut(added), cut(changed), cut(removed)
	r.options.Events.Emit(events.RuleRepositoryUpdated, now, ev, event_log.Index{Summary: summary})
}
