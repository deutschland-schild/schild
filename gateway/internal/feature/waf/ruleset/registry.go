package ruleset

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
)

// Settings is where the state of a repository lives: schild.yaml and the
// settings overlay of the app.
type Settings interface {
	// Config is the effective configuration, overlay included.
	Config() *config.Site
	// RuleState returns the state in schild.yaml ("" when absent), the
	// overlay value ("" when none) and who set it.
	RuleState(repository string) (base, overlay string, owner Owner)
	// SetRuleState writes the overlay value (or drops it with reset) and its
	// owner, validates the result like schild.yaml and makes it effective.
	SetRuleState(ctx context.Context, repository, state string, reset bool, owner Owner) error
	// CRSSettings returns paranoia level and blocking threshold of
	// schild.yaml (zero when absent).
	CRSSettings() CRSSettings
	// SetCRSSettings replaces the overlay values of rules.crs (zero drops
	// one), validates the result like schild.yaml and makes it effective.
	SetCRSSettings(ctx context.Context, s CRSSettings) error
}

// Options of a Registry.
type Options struct {
	Store    *store.Store
	Composer *Composer
	Settings Settings
	Events   *eventlog.Log
	Log      *slog.Logger
	Metrics  *metrics.Metrics
	Now      func() time.Time
	// Mode is the gateway mode of the rule lists.
	Mode func() string
	// Hits are the rule hits of the last 24 h by rule id and the requests
	// of that window.
	Hits       func(now time.Time) (map[string]int64, int64)
	CRSVersion string
	// Websites are the ids of the websites schild serves, for the states a
	// website sets of its own (FEAT-02, FEAT-04); nil: none is listed.
	Websites func() []string
	// OnLocal is called with the text of rules.d after a sync changed it.
	OnLocal func(text string)
	// Hub are the options of the crowdsec source; Store, Config, Events,
	// Log, Now, Builder and Decisions are set here.
	Hub waf_crowdsec.Options
}

// Registry holds the repositories, answers what a rule does now and is the
// one write path of states, syncs, resets and decisions, for the dashboard
// and the agent API alike.
type Registry struct {
	o        Options
	crs      *crsRepo
	crowdsec *crowdsecRepo
	local    *localRepo
	repos    []Repository

	// mu guards decisions, the repository/rule -> kind map: the request path
	// and the reads of both APIs take it, the write path takes it through
	// setDecision, dropDecision and decision only.
	mu        sync.Mutex
	decisions map[string]map[string]store.RuleDecision // repository/rule -> kind
	// opMu serialises the writes of the APIs.
	opMu sync.Mutex
}

// New loads the decisions and the repositories. rules.d is read here: a file
// that cannot be read stops the start.
func New(ctx context.Context, o Options) (*Registry, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Mode == nil {
		o.Mode = func() string { return o.Settings.Config().Mode }
	}
	r := &Registry{o: o, decisions: map[string]map[string]store.RuleDecision{}}
	ds, err := o.Store.RuleDecisions(ctx)
	if err != nil {
		return nil, fmt.Errorf("rule decisions: %w", err)
	}
	for _, d := range ds {
		if d.Kind == store.DecisionDisabled { // ADR-0004: approvals stored before mean nothing
			r.setDecision(d)
		}
	}
	r.crs = &crsRepo{reg: r, version: o.CRSVersion}
	r.local = &localRepo{reg: r}
	if err := r.local.load(); err != nil {
		return nil, err
	}
	ho := o.Hub
	ho.Store, ho.Config, ho.Events, ho.Log, ho.Now = o.Store, o.Settings.Config, o.Events, o.Log, o.Now
	ho.Builder, ho.Decisions = o.Composer.HubBuilder(), crowdsecDecisions{r}
	r.crowdsec = &crowdsecRepo{reg: r, src: waf_crowdsec.New(ho)}
	r.repos = []Repository{r.crs, r.crowdsec, r.local}
	return r, nil
}

// Hub is the source of the repository crowdsec.
func (r *Registry) Hub() *waf_crowdsec.Source { return r.crowdsec.src }

func (r *Registry) cfg() *config.Site    { return r.o.Settings.Config() }
func (r *Registry) now() time.Time       { return r.o.Now().UTC().Truncate(time.Second) }
func (r *Registry) log() *slog.Logger    { return r.o.Log }
func key(repository, rule string) string { return repository + "\x00" + rule }
func (r *Registry) repo(id string) Repository {
	for _, x := range r.repos {
		if x.ID() == id {
			return x
		}
	}
	return nil
}

// State is the effective state of a repository.
func (r *Registry) State(repository string) string { return r.cfg().Rules.State(repository) }

// Prepare puts crs and local into the first build and chooses the crowdsec
// set; Start builds. A start never fails because of crowdsec.
func (r *Registry) Prepare(ctx context.Context) {
	r.o.Composer.Init(func(cfg *waf.Config) {
		r.crs.Apply(cfg, r.State(rules.RepoCRS), r.removeIDs(rules.RepoCRS, nil))
		set := r.local.current()
		r.local.Apply(cfg, r.State(rules.RepoLocal), r.removeIDs(rules.RepoLocal, r.local.idsOf(set)))
	})
	r.crowdsec.src.Prepare(ctx)
}

// Start builds the first WAF.
func (r *Registry) Start() error {
	if err := r.o.Composer.Start(); err != nil {
		return err
	}
	r.crowdsec.src.AfterStart()
	return nil
}

// Run updates the crowdsec rules until ctx ends.
func (r *Registry) Run(ctx context.Context) { r.crowdsec.src.Run(ctx) }

// LocalText is the text of the running local rules.
func (r *Registry) LocalText() string { return r.local.current().text }

// LocalRules counts the local rules.
func (r *Registry) LocalRules() int { return len(r.local.current().rules) }

// ---------------------------------------------------------------- decisions

func (r *Registry) setDecision(d store.RuleDecision) {
	k := key(d.Repository, d.Rule)
	m := r.decisions[k]
	if m == nil {
		m = map[string]store.RuleDecision{}
		r.decisions[k] = m
	}
	m[d.Kind] = d
}

func (r *Registry) dropDecision(repository, rule, kind string) {
	if m := r.decisions[key(repository, rule)]; m != nil {
		delete(m, kind)
	}
}

func (r *Registry) decision(repository, rule, kind string) (store.RuleDecision, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.decisions[key(repository, rule)][kind]
	return d, ok
}

// disabledBy says whether a person or an agent disabled the rule.
func (r *Registry) disabledBy(repository, rule string) (string, bool) {
	d, ok := r.decision(repository, rule, store.DecisionDisabled)
	return d.By, ok
}

// crowdsecDecisions are the decisions as internal/feature/waf_crowdsec reads them.
type crowdsecDecisions struct{ r *Registry }

func (c crowdsecDecisions) Disabled(rule string) (string, bool) {
	return c.r.disabledBy(rules.RepoCrowdsec, rule)
}

// configDisabled are the disabled_rules of schild.yaml.
func (r *Registry) configDisabled(repository string) map[string]bool {
	list := r.cfg().Rules.Disabled(repository)
	m := make(map[string]bool, len(list))
	for _, x := range list {
		m[x] = true
	}
	return m
}

// removeIDs are the disabled rules of crs or local as SecRule ids, those of
// present only when present is not nil.
func (r *Registry) removeIDs(repository string, present map[int]bool) []int {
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

// configDisabledIDs are the disabled rules of schild.yaml as SecRule ids, the
// entries that are not ids left out.
func (r *Registry) configDisabledIDs(repository string) map[int]bool {
	set := map[int]bool{}
	for id := range r.configDisabled(repository) {
		if n, err := strconv.Atoi(id); err == nil {
			set[n] = true
		}
	}
	return set
}

// addDecisionIDs adds the rules disabled by a decision to set.
func (r *Registry) addDecisionIDs(set map[int]bool, repository string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix := repository + "\x00"
	for k, m := range r.decisions {
		if rule, ok := strings.CutPrefix(k, prefix); ok {
			if _, dis := m[store.DecisionDisabled]; dis {
				if n, err := strconv.Atoi(rule); err == nil {
					set[n] = true
				}
			}
		}
	}
}

// facts are the facts of contract/rules for one rule: crowdsec brings its
// own, crs and local get the decisions here.
func (r *Registry) facts(repository string, e Entry) rules.Input {
	in := e.Input
	if repository == rules.RepoCrowdsec {
		return in
	}
	switch by, ok := r.disabledBy(repository, e.ID); {
	case r.configDisabled(repository)[e.ID]:
		in.Disabled, in.DisabledBy = true, rules.ByConfig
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
// website is the website of the request, "" without one: the state of the
// repository is the one the website sets in schild.yaml, else the one of the
// gateway (FEAT-02, FEAT-04, contracts/website-scope.md sections 3 and 4).
func (r *Registry) Effect(website, repository string, id int, mode string, now time.Time) rules.Rule {
	var in rules.Input
	switch repository {
	case rules.RepoCRS:
		in = rules.Input{Origin: rules.OriginRelease}
	case rules.RepoLocal:
		in = rules.Input{Origin: rules.OriginOperator}
	case rules.RepoCrowdsec:
		in = r.crowdsec.src.Lookup(id)
	default:
		return rules.Rule{Status: rules.StatusActive, Effect: rules.EffectDetect}
	}
	in.Mode, in.State, in.Now = mode, r.cfg().RuleState(website, repository), now.Unix()
	return rules.Compute(in)
}

// ---------------------------------------------------------------- reads

func (r *Registry) rule(repository string, e Entry, mode string, now time.Time, hits map[string]int64, total int64) Rule {
	in := r.facts(repository, e)
	in.Mode, in.State, in.Now = mode, r.State(repository), now.Unix()
	c := rules.Compute(in)
	return Rule{Repository: repository, ID: e.ID, Name: e.Name, Msg: e.Msg, Version: e.Version, Origin: in.Origin, Status: c.Status, Effect: c.Effect,
		LimitedBy: c.LimitedBy, DisabledBy: c.DisabledBy, Hits24h: hits[e.ID], MatchShare24h: share(hits[e.ID], total), ParanoiaLevel: e.Paranoia,
		Crowdsec: e.Crowdsec}
}

func share(hits, total int64) *float64 {
	if total <= 0 {
		return nil
	}
	v := math.Round(float64(hits)/float64(total)*1e6) / 1e6
	return &v
}

func (r *Registry) hits(now time.Time) (map[string]int64, int64) {
	if r.o.Hits == nil {
		return map[string]int64{}, 0
	}
	return r.o.Hits(now)
}

// view builds the RuleRepository of one repository.
func (r *Registry) view(repo Repository, mode string, now time.Time) RepositoryView {
	id := repo.ID()
	st, v := r.repositoryHeader(id, mode)
	v.Websites = r.websiteStates(id, mode)
	repo.Describe(&v, st)
	for _, x := range repo.Rules() {
		in := r.facts(id, x)
		in.Mode, in.State, in.Now = mode, st, now.Unix()
		v.Counts.Rules++
		countStatus(&v.Counts, rules.Compute(in).Status)
	}
	return v
}

// repositoryHeader is the state and the effective state of a repository, the
// part of the view that comes before the repository describes itself.
func (r *Registry) repositoryHeader(id, mode string) (string, RepositoryView) {
	base, overlay, owner := r.o.Settings.RuleState(id)
	st, src := rules.EffectiveState(id, base, overlay, owner.By)
	sw := rules.ApplySwitch(id, base, overlay, owner.By, "", owner.By, false)
	cs := base
	if cs == "" {
		cs = rules.DefaultState(id)
	}
	v := RepositoryView{ID: id, State: st, ConfigState: cs, StateSource: src, Differs: sw.Differs}
	if overlay != "" && owner.At != "" {
		at := owner.At
		v.StateSetAt = &at
	}
	if src == rules.ByAgent {
		v.StateSetBy = &TokenRef{TokenID: owner.TokenID, Label: owner.Label}
	}
	e := rules.EffectOfRepository(st, mode)
	v.Effect, v.LimitedBy = e.Effect, e.LimitedBy
	return st, v
}

// countStatus counts one rule of a repository by its status.
func countStatus(c *Counts, status string) {
	switch status {
	case rules.StatusDisabled:
		c.Disabled++
	case rules.StatusSettling:
		c.Settling++
	}
}

// websiteStates lists the websites that set a state of their own for a
// repository in schild.yaml, in the order of their ids, with what the
// repository does there: off while the gateway has it off.
func (r *Registry) websiteStates(repository, mode string) []WebsiteState {
	if r.o.Websites == nil {
		return nil
	}
	cfg := r.cfg()
	if len(cfg.Websites) == 0 {
		return nil
	}
	ids := r.o.Websites()
	sort.Strings(ids)
	var out []WebsiteState
	for _, id := range ids {
		w, ok := cfg.Websites[id]
		if !ok {
			continue
		}
		own := w.Rules.State(repository)
		if own == "" {
			continue
		}
		out = append(out, WebsiteState{Website: id, State: own, Effect: rules.EffectOfRepository(cfg.RuleState(id, repository), mode).Effect})
	}
	return out
}

// Repositories lists every repository: crs, crowdsec, local.
func (r *Registry) Repositories() RepositoryList {
	mode, now := r.o.Mode(), r.now()
	out := RepositoryList{Items: make([]RepositoryView, 0, len(r.repos))}
	for _, x := range r.repos {
		out.Items = append(out.Items, r.view(x, mode, now))
	}
	return out
}

// Repository returns one repository.
func (r *Registry) Repository(id string) (RepositoryView, error) {
	x := r.repo(id)
	if x == nil {
		return RepositoryView{}, ErrNotFound
	}
	return r.view(x, r.o.Mode(), r.now()), nil
}

// Filter of the rule list.
type Filter struct {
	Repository string
	Status     string
}

var repoOrder = map[string]int{rules.RepoCRS: 0, rules.RepoCrowdsec: 1, rules.RepoLocal: 2}

// Rules lists every rule of every repository: rules with hits first, then by
// repository and id.
func (r *Registry) Rules(f Filter) []Rule {
	mode, now := r.o.Mode(), r.now()
	hits, total := r.hits(now)
	var out []Rule
	for _, x := range r.repos {
		if f.Repository != "" && x.ID() != f.Repository {
			continue
		}
		out = r.appendRules(out, x.ID(), x.Rules(), f.Status, mode, now, hits, total)
	}
	sort.SliceStable(out, func(i, j int) bool { return ruleLess(out[i], out[j]) })
	return out
}

// appendRules adds the rules of one repository that match the status filter.
func (r *Registry) appendRules(out []Rule, repository string, entries []Entry, status, mode string, now time.Time, hits map[string]int64, total int64) []Rule {
	for _, e := range entries {
		rl := r.rule(repository, e, mode, now, hits, total)
		if status == "" || rl.Status == status {
			out = append(out, rl)
		}
	}
	return out
}

// ruleLess is the order of the rule list: hits first, then by repository and
// id.
func ruleLess(a, b Rule) bool {
	if a.Hits24h != b.Hits24h {
		return a.Hits24h > b.Hits24h
	}
	if a.Repository != b.Repository {
		return repoOrder[a.Repository] < repoOrder[b.Repository]
	}
	x, _ := strconv.Atoi(a.ID)
	y, _ := strconv.Atoi(b.ID)
	return x < y
}

func (r *Registry) entry(repository, id string) (Entry, bool) {
	x := r.repo(repository)
	if x == nil {
		return Entry{}, false
	}
	for _, e := range x.Rules() {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// HasRule reports whether a repository has the rule.
func (r *Registry) HasRule(repository, id string) bool {
	_, ok := r.entry(repository, id)
	return ok
}

// Rule returns one rule with its SecLang and the decisions on it.
func (r *Registry) Rule(repository, id string) (RuleDetail, error) {
	e, ok := r.entry(repository, id)
	if !ok {
		return RuleDetail{}, ErrNotFound
	}
	now := r.now()
	hits, total := r.hits(now)
	d := RuleDetail{Rule: r.rule(repository, e, r.o.Mode(), now, hits, total), SecLang: e.SecLang, File: e.File}
	if r.decisionByConfig(repository, id, e.Name) {
		d.Decisions = append(d.Decisions, Decision{Kind: store.DecisionDisabled, By: rules.ByConfig})
	}
	if x, ok := r.decision(repository, id, store.DecisionDisabled); ok {
		dec := Decision{Kind: store.DecisionDisabled, Version: x.Version, By: x.By, Note: x.Note, At: msg.FormatTime(x.At)}
		if x.By == rules.ByAgent {
			dec.Token = &TokenRef{TokenID: x.TokenID, Label: x.TokenLabel}
		}
		if len(d.Decisions) == 0 { // schild.yaml decides
			d.Decisions = append(d.Decisions, dec)
		}
	}
	return d, nil
}

// decisionByConfig says whether schild.yaml disables the rule: crowdsec names
// its rules there by name, crs and local by id.
func (r *Registry) decisionByConfig(repository, id, name string) bool {
	disabled := r.configDisabled(repository)
	if repository == rules.RepoCrowdsec {
		return disabled[name]
	}
	return disabled[id]
}
