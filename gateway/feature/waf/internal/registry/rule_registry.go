package registry

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/engine"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/feature/waf_crowdsec"
)

// RuleRegistry holds the repositories, answers what a rule does now and is the
// one write path of modes, syncs, resets and decisions, for the dashboard
// and the agent API alike.
type RuleRegistry struct {
	// dependencies
	options RuleRegistryOptions

	// instantiated
	settings     *ruleSettings
	crs          *crsRepository
	crowdsec     *crowdsecRepository
	local        *localRepository
	repositories []Repository // the three above, in the order of the lists

	// state
	stored        *storedDecisions
	writeLock     sync.Mutex                         // one write of the APIs at a time
	decisionsLock sync.Mutex                         // guards decisions
	decisions     map[string]map[string]ruleDecision // decisionKey -> kind
	metrics       *metrics.Metrics                   // nil until UseMetrics
}

// RuleRegistryOptions are what NewRuleRegistry gets. Now, Log and Mode have a default.
type RuleRegistryOptions struct {
	Store    *store.Store
	Composer *Composer
	Config   config.WAFConfig // with its defaults
	Audit    audit_log.RecordsChanges
	// SettingsChanged is called after people here or in the group changed a setting.
	SettingsChanged func(ctx context.Context)
	Events          events.EventLog
	Log             *slog.Logger
	Now             func() time.Time
	// Mode is the gateway mode of the rule lists.
	Mode func() string
	// Hits are the rule hits of the last 24 h by rule id and the requests
	// of that window.
	Hits       func(now time.Time) (map[string]int64, int64)
	CRSVersion string
	// OwnEnforcementModes are the modes that websites of the config that runs set of their own, by the
	// id of the website (FEAT-02, FEAT-04).
	OwnEnforcementModes func() map[string]rules.WebsiteEnforcementModes
	// Hub are the options of the crowdsec source; Store, Settings, Events,
	// Log, Now, Builder and Decisions are set here, Check and Cost when they are nil.
	Hub waf_crowdsec.Options
}

// crowdsecDecisions are the decisions as feature/waf_crowdsec reads them.
type crowdsecDecisions struct{ registry *RuleRegistry }

// NewRuleRegistry loads the decisions and the repositories. rules.d is read here: a file
// that cannot be read stops the start.
func NewRuleRegistry(ctx context.Context, o RuleRegistryOptions) (*RuleRegistry, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	settings, err := loadRuleSettings(ctx, o)
	if err != nil {
		return nil, err
	}
	r := &RuleRegistry{options: o, settings: settings, stored: &storedDecisions{database: o.Store}, decisions: map[string]map[string]ruleDecision{}}
	ds, err := r.stored.all(ctx)
	if err != nil {
		return nil, fmt.Errorf("rule decisions: %w", err)
	}
	for _, d := range ds {
		if d.Kind == ruleset.DecisionDisabled { // ADR-0004: approvals stored before mean nothing
			r.setDecision(d)
		}
	}
	r.crs = &crsRepository{registry: r, version: o.CRSVersion}
	r.local = &localRepository{registry: r}
	if err := r.local.load(); err != nil {
		return nil, err
	}
	ho := o.Hub
	ho.Store, ho.Settings, ho.Events, ho.Log, ho.Now = o.Store, r.crowdsecSettings, o.Events, o.Log, o.Now
	ho.Builder, ho.Decisions = o.Composer.HubBuilder(), crowdsecDecisions{r}
	setHubChecks(&ho)
	r.crowdsec = &crowdsecRepository{registry: r, source: waf_crowdsec.New(ho)}
	r.repositories = []Repository{r.crs, r.crowdsec, r.local}
	return r, nil
}

// setHubChecks has the engine try out new crowdsec rules, unless a test brings its own checks.
func setHubChecks(o *waf_crowdsec.Options) {
	if o.Check == nil {
		o.Check = engine.CheckHub
	}
	if o.Cost == nil {
		o.Cost = func(ctx context.Context, reference, candidate []waf.HubRule) (crowdsec.CostSample, error) {
			return engine.MeasureHubCost(ctx, reference, candidate, crowdsec.CostBudgetS*time.Second)
		}
	}
}

// UseMetrics counts the reloads of rules.d in m, and shows there whether the CRS runs.
// Called before the first change.
func (r *RuleRegistry) UseMetrics(m *metrics.Metrics) {
	r.metrics = m
	m.BaselineProtection.Set(baselineProtection(r.EnforcementMode(rules.RepoCRS)))
}

// Hub is the source of the repository crowdsec.
func (r *RuleRegistry) Hub() *waf_crowdsec.Source { return r.crowdsec.source }

func (r *RuleRegistry) now() time.Time           { return r.options.Now().UTC().Truncate(time.Second) }
func (r *RuleRegistry) log() *slog.Logger        { return r.options.Log }
func decisionKey(repository, rule string) string { return repository + "\x00" + rule }
func (r *RuleRegistry) repository(id rules.Repository) Repository {
	for _, x := range r.repositories {
		if x.ID() == id {
			return x
		}
	}
	return nil
}

// Prepare puts crs and local into the first build and chooses the crowdsec
// set; Start builds. A start never fails because of crowdsec.
func (r *RuleRegistry) Prepare(ctx context.Context) {
	r.options.Composer.changeFirstConfig(func(cfg *engine.Config) {
		r.crs.Apply(cfg, r.EnforcementMode(rules.RepoCRS), r.removeIDs(rules.RepoCRS, nil))
		set := r.local.current()
		r.local.Apply(cfg, r.EnforcementMode(rules.RepoLocal), r.removeIDs(rules.RepoLocal, r.local.idsOf(set)))
	})
	r.crowdsec.source.Prepare(ctx)
}

// Start builds the first WAF.
func (r *RuleRegistry) Start() error {
	if err := r.options.Composer.Start(); err != nil {
		return err
	}
	r.crowdsec.source.AfterStart()
	return nil
}

// Run updates the crowdsec rules until ctx ends.
func (r *RuleRegistry) Run(ctx context.Context) { r.crowdsec.source.Run(ctx) }

// LocalRulesText is the text of the running local rules.
func (r *RuleRegistry) LocalRulesText() string { return r.local.current().text }

// LocalRules counts the local rules.
func (r *RuleRegistry) LocalRules() int { return len(r.local.current().rules) }

// ---------------------------------------------------------------- decisions

func (r *RuleRegistry) setDecision(d ruleDecision) {
	k := decisionKey(d.Repository, d.Rule)
	m := r.decisions[k]
	if m == nil {
		m = map[string]ruleDecision{}
		r.decisions[k] = m
	}
	m[d.Kind] = d
}

func (r *RuleRegistry) dropDecision(repository rules.Repository, rule, kind string) {
	if m := r.decisions[decisionKey(repository.String(), rule)]; m != nil {
		delete(m, kind)
	}
}

func (r *RuleRegistry) decision(repository rules.Repository, rule, kind string) (ruleDecision, bool) {
	r.decisionsLock.Lock()
	defer r.decisionsLock.Unlock()
	d, ok := r.decisions[decisionKey(repository.String(), rule)][kind]
	return d, ok
}

// disabledBy says whether a person or an agent disabled the rule.
func (r *RuleRegistry) disabledBy(repository rules.Repository, rule string) (author.Kind, bool) {
	d, ok := r.decision(repository, rule, ruleset.DecisionDisabled)
	return d.By, ok
}

func (c crowdsecDecisions) Disabled(rule string) (author.Kind, bool) {
	return c.registry.disabledBy(rules.RepoCrowdsec, rule)
}

// configDisabled are the disabled_rules of the config.
func (r *RuleRegistry) configDisabled(repository rules.Repository) map[string]bool {
	list := r.settings.inForce().Disabled(repository)
	m := make(map[string]bool, len(list))
	for _, x := range list {
		m[x] = true
	}
	return m
}

// removeIDs are the disabled rules of crs or local as SecRule ids, those of
// present only when present is not nil.
func (r *RuleRegistry) removeIDs(repository rules.Repository, present map[int]bool) []int {
	set := r.configDisabledIDs(repository)
	r.addDecisionIDs(set, repository)
	var out []int
	for id := range set {
		if present == nil || present[id] {
			out = append(out, id)
		}
	}
	sort.Ints(out)
	return out
}

// configDisabledIDs are the disabled rules of the config as SecRule ids, the
// entries that are not ids left out.
func (r *RuleRegistry) configDisabledIDs(repository rules.Repository) map[int]bool {
	set := map[int]bool{}
	for id := range r.configDisabled(repository) {
		if n, err := strconv.Atoi(id); err == nil {
			set[n] = true
		}
	}
	return set
}

// addDecisionIDs adds the rules disabled by a decision to set.
func (r *RuleRegistry) addDecisionIDs(set map[int]bool, repository rules.Repository) {
	r.decisionsLock.Lock()
	defer r.decisionsLock.Unlock()
	prefix := repository.String() + "\x00"
	for k, m := range r.decisions {
		if rule, ok := strings.CutPrefix(k, prefix); ok {
			if _, dis := m[ruleset.DecisionDisabled]; dis {
				if n, err := strconv.Atoi(rule); err == nil {
					set[n] = true
				}
			}
		}
	}
}

// facts are the facts of contract/rules for one rule: crowdsec brings its
// own, crs and local get the decisions here.
func (r *RuleRegistry) facts(repository rules.Repository, e RepositoryRule) rules.Input {
	in := e.Input
	if repository == rules.RepoCrowdsec {
		return in
	}
	switch by, ok := r.disabledBy(repository, e.ID); {
	case r.configDisabled(repository)[e.ID]:
		in.Disabled, in.DisabledBy = true, author.Config
	case ok:
		in.Disabled, in.DisabledBy = true, by
	}
	return in
}

// ---------------------------------------------------------------- request path

// Effect says what a matched rule does right now: the one per-request lookup
// of the gate (contract/rules). For crs and local the rule is the
// repository's: their disabled rules are not in the WAF. For crowdsec id is
// the base id. An atomic read and a pure function, nothing else.
//
// website is the website of the request, "" without one: the mode of the
// repository is the one the website sets in the Caddyfile, else the one of the
// gateway (FEAT-02, FEAT-04, contracts/website-scope.md sections 3 and 4).
func (r *RuleRegistry) Effect(website string, repository rules.Repository, id int, mode string, now time.Time) rules.Rule {
	var in rules.Input
	switch repository {
	case rules.RepoCRS:
		in = rules.Input{Origin: rules.OriginRelease}
	case rules.RepoLocal:
		in = rules.Input{Origin: rules.OriginOperator}
	case rules.RepoCrowdsec:
		in = r.crowdsec.source.Lookup(id)
	default:
		return rules.Rule{Status: rules.StatusActive, Effect: rules.EffectDetect}
	}
	in.Mode, in.EnforcementMode, in.Now = mode, r.options.OwnEnforcementModes()[website].InForce(repository, r.EnforcementMode(repository)), now.Unix()
	return rules.Compute(in)
}

// ---------------------------------------------------------------- reads

func (r *RuleRegistry) rule(repository rules.Repository, e RepositoryRule, mode string, now time.Time, hits map[string]int64, total int64) ruleset.Rule {
	in := r.facts(repository, e)
	in.Mode, in.EnforcementMode, in.Now = mode, r.EnforcementMode(repository), now.Unix()
	c := rules.Compute(in)
	return ruleset.Rule{Repository: repository, ID: e.ID, Name: e.Name, Msg: e.Msg, Version: e.Version, Origin: in.Origin, Status: c.Status, Effect: c.Effect,
		LimitedBy: c.LimitedBy, DisabledBy: c.DisabledBy, Hits24h: hits[e.ID], MatchShare24h: matchShare(hits[e.ID], total), ParanoiaLevel: e.Paranoia,
		Crowdsec: e.Crowdsec}
}

func matchShare(hits, total int64) *float64 {
	if total <= 0 {
		return nil
	}
	v := math.Round(float64(hits)/float64(total)*1e6) / 1e6
	return &v
}

func (r *RuleRegistry) hits(now time.Time) (map[string]int64, int64) {
	if r.options.Hits == nil {
		return map[string]int64{}, 0
	}
	return r.options.Hits(now)
}

// view builds the RuleRepository of one repository.
func (r *RuleRegistry) view(repo Repository, mode string, now time.Time) ruleset.RepositoryView {
	id := repo.ID()
	st, v := r.repositoryHeader(id, mode)
	v.Websites = r.websiteEnforcementModes(id, mode)
	repo.Describe(&v, st)
	for _, x := range repo.Rules() {
		in := r.facts(id, x)
		in.Mode, in.EnforcementMode, in.Now = mode, st, now.Unix()
		v.Counts.Rules++
		countStatus(&v.Counts, rules.Compute(in).Status)
	}
	return v
}

// repositoryHeader is the mode and the effective mode of a repository, the
// part of the view that comes before the repository describes itself.
func (r *RuleRegistry) repositoryHeader(id rules.Repository, mode string) (rules.EnforcementMode, ruleset.RepositoryView) {
	base, overlay := r.settings.inForce().modes(id)
	owner := r.settings.owners(context.Background())[id.String()]
	st, src := rules.EffectiveEnforcementMode(id, base, overlay, owner.By)
	sw := rules.ApplySwitch(id, base, overlay, owner.By, rules.EnforcementMode{}, owner.By, false)
	cs := base
	if cs.IsZero() {
		cs = rules.DefaultEnforcementMode(id)
	}
	v := ruleset.RepositoryView{ID: id, Mode: st, ConfigMode: cs, ModeSource: src, Differs: sw.Differs}
	if !overlay.IsZero() && owner.At != "" {
		at := owner.At
		v.ModeSetAt = &at
	}
	if src == author.Agent {
		v.ModeSetBy = &ruleset.TokenRef{TokenID: owner.TokenID, Label: owner.Label}
	}
	e := rules.EffectOfRepository(st, mode)
	v.Effect, v.LimitedBy = e.Effect, e.LimitedBy
	return st, v
}

// countStatus counts one rule of a repository by its status.
func countStatus(c *ruleset.Counts, status rules.Status) {
	switch status {
	case rules.StatusDisabled:
		c.Disabled++
	case rules.StatusSettling:
		c.Settling++
	}
}

// websiteEnforcementModes lists the websites that set a mode of their own for a
// repository in their site block, in the order of their ids, with what the
// repository does there: off while the gateway has it off.
func (r *RuleRegistry) websiteEnforcementModes(repository rules.Repository, mode string) []ruleset.WebsiteEnforcementMode {
	websites := r.options.OwnEnforcementModes()
	var out []ruleset.WebsiteEnforcementMode
	for _, id := range slices.Sorted(maps.Keys(websites)) {
		own := websites[id].EnforcementMode(repository)
		if own.IsZero() {
			continue
		}
		out = append(out, ruleset.WebsiteEnforcementMode{Website: id, Mode: own, Effect: rules.EffectOfRepository(websites[id].InForce(repository, r.EnforcementMode(repository)), mode).Effect})
	}
	return out
}

// Repositories lists every repository: crs, crowdsec, local.
func (r *RuleRegistry) Repositories() ruleset.RepositoryList {
	mode, now := r.options.Mode(), r.now()
	out := ruleset.RepositoryList{Items: make([]ruleset.RepositoryView, 0, len(r.repositories))}
	for _, x := range r.repositories {
		out.Items = append(out.Items, r.view(x, mode, now))
	}
	return out
}

// Repository returns one repository.
func (r *RuleRegistry) Repository(id rules.Repository) (ruleset.RepositoryView, error) {
	x := r.repository(id)
	if x == nil {
		return ruleset.RepositoryView{}, ruleset.ErrNotFound
	}
	return r.view(x, r.options.Mode(), r.now()), nil
}

var repositoryOrder = map[rules.Repository]int{rules.RepoCRS: 0, rules.RepoCrowdsec: 1, rules.RepoLocal: 2}

// Rules lists every rule of every repository: rules with hits first, then by
// repository and id.
func (r *RuleRegistry) Rules(f ruleset.Filter) []ruleset.Rule {
	mode, now := r.options.Mode(), r.now()
	hits, total := r.hits(now)
	var out []ruleset.Rule
	for _, x := range r.repositories {
		if !f.Repository.IsZero() && x.ID() != f.Repository {
			continue
		}
		out = r.appendRules(out, x.ID(), x.Rules(), f.Status, mode, now, hits, total)
	}
	sort.SliceStable(out, func(i, j int) bool { return ruleLess(out[i], out[j]) })
	return out
}

// appendRules adds the rules of one repository that match the status filter.
func (r *RuleRegistry) appendRules(out []ruleset.Rule, repository rules.Repository, entries []RepositoryRule, status rules.Status, mode string, now time.Time, hits map[string]int64, total int64) []ruleset.Rule {
	for _, e := range entries {
		rl := r.rule(repository, e, mode, now, hits, total)
		if status.IsZero() || rl.Status == status {
			out = append(out, rl)
		}
	}
	return out
}

// ruleLess is the order of the rule list: hits first, then by repository and
// id.
func ruleLess(a, b ruleset.Rule) bool {
	if a.Hits24h != b.Hits24h {
		return a.Hits24h > b.Hits24h
	}
	if a.Repository != b.Repository {
		return repositoryOrder[a.Repository] < repositoryOrder[b.Repository]
	}
	x, _ := strconv.Atoi(a.ID)
	y, _ := strconv.Atoi(b.ID)
	return x < y
}

func (r *RuleRegistry) findRule(repository rules.Repository, id string) (RepositoryRule, bool) {
	x := r.repository(repository)
	if x == nil {
		return RepositoryRule{}, false
	}
	for _, e := range x.Rules() {
		if e.ID == id {
			return e, true
		}
	}
	return RepositoryRule{}, false
}

// HasRule reports whether a repository has the rule.
func (r *RuleRegistry) HasRule(repository rules.Repository, id string) bool {
	_, ok := r.findRule(repository, id)
	return ok
}

// Rule returns one rule with its SecLang and the decisions on it.
func (r *RuleRegistry) Rule(repository rules.Repository, id string) (ruleset.RuleDetail, error) {
	e, ok := r.findRule(repository, id)
	if !ok {
		return ruleset.RuleDetail{}, ruleset.ErrNotFound
	}
	now := r.now()
	hits, total := r.hits(now)
	d := ruleset.RuleDetail{Rule: r.rule(repository, e, r.options.Mode(), now, hits, total), SecLang: e.SecLang, File: e.File}
	if r.decisionByConfig(repository, id, e.Name) {
		d.Decisions = append(d.Decisions, ruleset.Decision{Kind: ruleset.DecisionDisabled, By: author.Config})
	}
	if x, ok := r.decision(repository, id, ruleset.DecisionDisabled); ok {
		dec := ruleset.Decision{Kind: ruleset.DecisionDisabled, Version: x.Version, By: x.By, Note: x.Note, At: msg.FormatTime(x.At)}
		if x.By == author.Agent {
			dec.Token = &ruleset.TokenRef{TokenID: x.TokenID, Label: x.TokenLabel}
		}
		if len(d.Decisions) == 0 { // the config decides
			d.Decisions = append(d.Decisions, dec)
		}
	}
	return d, nil
}

// decisionByConfig says whether the config disables the rule: crowdsec names
// its rules there by name, crs and local by id.
func (r *RuleRegistry) decisionByConfig(repository rules.Repository, id, name string) bool {
	disabled := r.configDisabled(repository)
	if repository == rules.RepoCrowdsec {
		return disabled[name]
	}
	return disabled[id]
}

var (
	_ waf_crowdsec.Decisions   = crowdsecDecisions{}
	_ ruleset.RuleRepositories = (*RuleRegistry)(nil)
)
