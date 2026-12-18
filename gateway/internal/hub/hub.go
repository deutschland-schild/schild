// Package hub runs the public CrowdSec Hub rules of the rule repository
// crowdsec (D39, D73, contracts/crowdsec-hub.md): which set loads, the hourly
// update, the reset to the image snapshot and the per-rule facts the effect
// needs (origin, settling, decisions). The rules themselves are
// contract/crowdsec, the effect is contract/rules, the repository around it is
// internal/ruleset.
//
// No account, no Central API, no IP lists, nothing is sent to CrowdSec: one
// public file is fetched, and the only thing its host learns is the address of
// the server. Nothing here runs on a request path except Lookup, an atomic
// read. A failed, slow or hostile update never touches the running rules, and
// a start never fails because of this source.
package hub

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/waf"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// Store rows next to crowdsec.StoreKey. The row of the dashboard's disabled
// rules (D39) is gone: decisions live in the rule_decisions table (D73).
const statusKey = "crowdsec_hub_status_v1"

// maxListItems is the cap of the event and API schemas.
const maxListItems = 16

//go:embed snapshot.json
var imageSnapshot []byte

// ErrNoSnapshot: Reset has no image snapshot to go back to.
var ErrNoSnapshot = errors.New("hub: no image snapshot")

// Builder puts hub rules into the running WAF (the composer of
// internal/ruleset). PrepareHub runs outside every lock of the request path.
type Builder interface {
	SetHub(hub []waf.HubRule)
	HubLoaded() int
	PrepareHub(hub []waf.HubRule) (*waf.Instance, uint64, error)
	CommitHub(inst *waf.Instance, gen uint64, hub []waf.HubRule) bool
}

// Options of a Source.
type Options struct {
	Store   *store.Store
	Builder Builder
	Config  func() *config.Site
	Events  *eventlog.Log
	Log     *slog.Logger
	Now     func() time.Time
	// Decisions are the decisions of people and agents on single rules
	// (internal/ruleset); nil: none.
	Decisions Decisions
	// Image is the snapshot of the image (nil: the embedded one).
	Image []byte
	// Tests only.
	Client         *http.Client
	CompileTimeout time.Duration
	Check          func([]waf.HubRule) error
	// Cost measures a candidate against the snapshot (nil: waf.MeasureHubCost).
	Cost func(ctx context.Context, reference, candidate []waf.HubRule) (crowdsec.CostSample, error)
}

// Decisions are the disabled rules of the repository crowdsec, by base id as
// a string.
type Decisions interface {
	// Disabled says whether a person or an agent disabled the rule, and who.
	Disabled(rule string) (by string, ok bool)
}

// Refusal is the last refused update.
type Refusal struct {
	At   string `json:"at"`
	Code string `json:"code"`
}

// Change counts the last change of the running set.
type Change struct {
	Added   int `json:"added"`
	Changed int `json:"changed"`
	Removed int `json:"removed"`
}

// RuleView is the CrowdsecRule of both APIs.
type RuleView struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Licence       string   `json:"licence"`
	Label         string   `json:"label,omitempty"`
	Description   string   `json:"description,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
	CWEs          []string `json:"cwes,omitempty"`
	Attack        []string `json:"attack,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	FirstSeen     string   `json:"first_seen,omitempty"`
	ChangedAt     string   `json:"changed_at,omitempty"`
	SettlingUntil *string  `json:"settling_until,omitempty"`
}

// Rule is one loaded rule for the rule lists.
type Rule struct {
	BaseID int
	Msg    string
	View   RuleView
	// Facts of contract/rules: origin, the decisions and settling. Mode and
	// state are the caller's.
	Input rules.Input
	// SecLang of every group, for the detail.
	SecLang []string
}

// Info is the crowdsec object of a RuleRepository in both APIs.
type Info struct {
	UpdateState     string                 `json:"update_state"`
	AutoUpdate      bool                   `json:"auto_update"`
	IntervalS       int                    `json:"interval_s,omitempty"`
	Pin             string                 `json:"pin,omitempty"`
	SettlingS       int                    `json:"settling_s"`
	SetSource       string                 `json:"set_source"`
	Skipped         []crowdsec.SkippedRule `json:"skipped"`
	IndexSHA256     string                 `json:"index_sha256,omitempty"`
	HubCommit       string                 `json:"hub_commit,omitempty"`
	LastCheckAt     *string                `json:"last_check_at,omitempty"`
	LastChange      *Change                `json:"last_change,omitempty"`
	LastRefusal     *Refusal               `json:"last_refusal,omitempty"`
	SnapshotAt      *string                `json:"snapshot_at,omitempty"`
	SnapshotAgeDays *int                   `json:"snapshot_age_days,omitempty"`
}

// Summary is what the shared fields of the repository need from the source.
type Summary struct {
	Info         Info
	Loaded       int
	Skipped      int
	LastChangeAt *string
}

// loaded is a set that runs or could run. The hub items are not kept: every
// load converts them again, and an update reads them from the new index.
type loaded struct {
	source      string // crowdsec.SetStored | SetImage
	etag        string
	indexDigest string
	commit      string
	fetchedAt   string
	notSelected int
	rules       []crowdsec.SetRule
	skipped     []crowdsec.SkippedRule
	extra       []crowdsec.SkippedRule // skipped before the set was written
}

// storedRow is the row crowdsec.StoreKey: the set with the ETag beside it.
// IndexSkipped lists what cannot be part of a set (a digest that does not fit,
// a deprecated version), so a restart still shows it. CostChecked says the set
// passed the measured cost check (D43); a row without it does not load.
type storedRow struct {
	Set          json.RawMessage        `json:"set"`
	ETag         string                 `json:"etag,omitempty"`
	IndexSkipped []crowdsec.SkippedRule `json:"index_skipped,omitempty"`
	CostChecked  bool                   `json:"cost_checked,omitempty"`
}

// persisted is the row statusKey: what a restart must not forget.
type persisted struct {
	LastCheck  string   `json:"last_check,omitempty"`
	LastChange string   `json:"last_change,omitempty"`
	Change     *Change  `json:"change,omitempty"`
	Refusal    *Refusal `json:"refusal,omitempty"`
	Failing    bool     `json:"failing,omitempty"` // the last check was refused
}

// view is the immutable state the request path reads: the facts of every
// loaded rule (contract/rules, without mode and state).
type view struct {
	rules map[int]rules.Input
}

// Source is the CrowdSec Hub rule source.
type Source struct {
	o    Options
	v    atomic.Pointer[view]
	sem  chan struct{} // one build at a time, also an abandoned one
	wake chan struct{}
	// around runs around every check of Run (AroundCheck); nil: none.
	around  atomic.Pointer[func(ctx context.Context, check func())]
	timeout time.Duration
	check   func([]waf.HubRule) error
	cost    func(ctx context.Context, reference, candidate []waf.HubRule) (crowdsec.CostSample, error)
	img     *crowdsec.Set

	// imgOnce loads imgSet: what the image snapshot runs, the mark of the
	// shrink and cost checks. Nil without a valid snapshot.
	imgOnce sync.Once
	imgSet  *loaded
	// release are the name and version of every item of the image snapshot:
	// these rules have origin release, everything else came as an update.
	release map[string]string

	// opMu serialises what changes the running set: updates and the switch.
	opMu sync.Mutex
	// mu guards the fields below; never held across a build or a fetch.
	mu   sync.Mutex
	cur  *loaded
	st   persisted
	seen map[int]bool // base ids loaded in this process
	// share is the index this node can hand to its group; refusedShared the
	// digest of one a member handed over and this node refused (share.go).
	share         *shared
	refusedShared string
	// resetAt: the last reset to the image snapshot, here or on a node of
	// the group; onReset tells the group of a reset made here.
	resetAt time.Time
	onReset func(at time.Time)
}

// New returns a source. Call Prepare before the first WAF build.
func New(o Options) *Source {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Image == nil {
		o.Image = imageSnapshot
	}
	s := &Source{o: o, sem: make(chan struct{}, 1), wake: make(chan struct{}, 1), timeout: o.CompileTimeout, check: o.Check,
		seen: map[int]bool{}, release: map[string]string{}}
	if s.timeout <= 0 {
		s.timeout = crowdsec.CompileTimeoutS * time.Second
	}
	if s.check == nil {
		s.check = waf.CheckHub
	}
	s.cost = o.Cost
	if s.cost == nil {
		s.cost = func(ctx context.Context, reference, candidate []waf.HubRule) (crowdsec.CostSample, error) {
			return waf.MeasureHubCost(ctx, reference, candidate, crowdsec.CostBudgetS*time.Second)
		}
	}
	return s
}

func (s *Source) cfg() config.CrowdsecRules { return s.o.Config().Rules.Crowdsec }

func (s *Source) now() time.Time { return s.o.Now().UTC().Truncate(time.Second) }

// Prepare restores the state and chooses the set of the first WAF build. It
// logs what goes wrong and never fails.
func (s *Source) Prepare(ctx context.Context) {
	defer func() {
		if v := recover(); v != nil {
			s.o.Log.Error("crowdsec hub: start without rules", "panic", v)
		}
	}()
	if raw, err := s.o.Store.Get(ctx, statusKey); err == nil {
		_ = json.Unmarshal(raw, &s.st)
	}
	s.img = parseImage(s.o.Image)
	if s.img != nil {
		for _, it := range s.img.Rules {
			s.release[it.Name] = it.Version
		}
	}
	l := s.chooseSet(ctx)
	s.setCurrent(l)
	if l != nil {
		s.o.Builder.SetHub(wafRules(l.rules))
		s.o.Log.Info("crowdsec rules", "state", s.cfg().State, "set", l.source, "loaded", len(l.rules), "skipped", len(l.skipped))
	}
}

// AfterStart notes a first WAF build that had to leave the hub rules out.
func (s *Source) AfterStart() {
	if s.running() != nil && s.o.Builder.HubLoaded() == 0 {
		s.setCurrent(nil)
	}
}

func (s *Source) running() *loaded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *Source) setCurrent(l *loaded) {
	s.mu.Lock()
	s.cur = l
	if l != nil {
		for i := range l.rules {
			s.seen[l.rules[i].BaseID] = true
		}
	}
	s.mu.Unlock()
	s.publish()
}

// publish rebuilds the view of the request path.
func (s *Source) publish() {
	v := &view{rules: map[int]rules.Input{}}
	for _, r := range s.Rules() {
		v.rules[r.BaseID] = r.Input
	}
	s.v.Store(v)
}

func configDisabled(cfg config.CrowdsecRules) map[string]bool {
	m := make(map[string]bool, len(cfg.DisabledRules))
	for _, n := range cfg.DisabledRules {
		m[n] = true
	}
	return m
}

// Lookup returns the facts of a matched rule on the request path: origin,
// decisions and settling (contract/rules without mode and state). A rule that
// left the set while its request was running counts as an update that waits,
// so it never blocks.
func (s *Source) Lookup(baseID int) rules.Input {
	if v := s.v.Load(); v != nil {
		if in, ok := v.rules[baseID]; ok {
			return in
		}
	}
	return rules.Input{Origin: rules.OriginUpdate, SettlingUntil: math.MaxInt64}
}

// IsHub reports whether id is the base id of a rule loaded in this process:
// its hits stay in the 24 h counters after it left the set.
func (s *Source) IsHub(baseID int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[baseID]
}

// origin says where a rule comes from: release when its name and version are
// in the image snapshot, else update.
func (s *Source) origin(name, version string) string {
	if v, ok := s.release[name]; ok && v == version {
		return rules.OriginRelease
	}
	return rules.OriginUpdate
}

// Rules lists the loaded rules by base id, with the facts of contract/rules.
func (s *Source) Rules() []Rule {
	cfg := s.cfg()
	conf := configDisabled(cfg)
	settling := int64(0)
	if cfg.SettlingS != nil {
		settling = int64(*cfg.SettlingS)
	}
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil {
		return nil
	}
	out := make([]Rule, 0, len(cur.rules))
	for i := range cur.rules {
		r := &cur.rules[i]
		v := RuleView{Name: r.Name, Version: r.Version, Licence: crowdsec.Licence, Label: r.Label, Description: r.Description,
			CVEs: clip(r.CVEs), CWEs: clip(r.CWEs), Attack: clip(r.Attack), Notes: r.Notes, FirstSeen: r.FirstSeen, ChangedAt: r.ChangedAt}
		id := strconv.Itoa(r.BaseID)
		in := rules.Input{Origin: s.origin(r.Name, r.Version)}
		switch by, ok := s.decided(id); {
		case conf[r.Name]:
			in.Disabled, in.DisabledBy = true, rules.ByConfig
		case ok:
			in.Disabled, in.DisabledBy = true, by
		}
		if in.Origin == rules.OriginUpdate {
			if t, err := msg.ParseTime(r.ChangedAt); err == nil && settling > 0 {
				in.SettlingUntil = t.Unix() + settling
				u := msg.FormatTime(t.Add(time.Duration(settling) * time.Second))
				v.SettlingUntil = &u
			}
		}
		out = append(out, Rule{BaseID: r.BaseID, Msg: "crowdsec hub " + r.Name, View: v, Input: in, SecLang: r.SecLang})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BaseID < out[j].BaseID })
	return out
}

func (s *Source) decided(id string) (string, bool) {
	if s.o.Decisions == nil {
		return "", false
	}
	return s.o.Decisions.Disabled(id)
}

// Rule returns one loaded rule.
func (s *Source) Rule(baseID int) (Rule, bool) {
	for _, r := range s.Rules() {
		if r.BaseID == baseID {
			return r, true
		}
	}
	return Rule{}, false
}

// Refresh publishes a changed configuration or decision that needs no
// rebuild.
func (s *Source) Refresh() { s.publish() }

// SetState applies a switch that already went into the configuration (App).
// The state counts at once for the next request; off against detect or block
// also builds a new instance in the background and swaps it. Requests in
// flight keep theirs, detect against block needs no build. Changes in a row
// coalesce: whoever gets the lock looks at the state of now, so one build runs
// at a time and the last state wins.
func (s *Source) SetState(ctx context.Context, rebuild bool) error {
	s.publish()
	if !rebuild {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.cfg().State == crowdsec.StateOff {
		return s.disable()
	}
	if s.running() != nil {
		return nil
	}
	l := s.chooseSet(ctx)
	if l == nil {
		return nil
	}
	if code := s.swap(wafRules(l.rules)); code != "" {
		return errors.New(code)
	}
	s.setCurrent(l)
	select {
	case s.wake <- struct{}{}: // the set may be old: check soon
	default:
	}
	return nil
}

// disable drops the running set for the off state (opMu held).
func (s *Source) disable() error {
	if s.running() == nil && s.o.Builder.HubLoaded() == 0 {
		return nil
	}
	if code := s.swap(nil); code != "" {
		return errors.New(code)
	}
	s.setCurrent(nil)
	return nil
}

// Reset goes back to the image snapshot (D43): it drops the stored set and
// runs the snapshot, without a restart. The state of the switch stays. In state
// off only the stored set goes: nothing runs that could be replaced. Without a
// snapshot nothing changes. The operator's way back when a stored set is the
// problem, with or without automatic updates. They go on afterwards, so a
// check is due soon; it passes the same checks as any other.
func (s *Source) Reset(ctx context.Context) error { return s.reset(ctx, true) }

// reset is Reset; tell false: the reset of another node of the group is
// followed here and not told on.
func (s *Source) reset(ctx context.Context, tell bool) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	l := s.image()
	if l == nil {
		return ErrNoSnapshot
	}
	off := s.cfg().State == crowdsec.StateOff
	if !off {
		if code := s.swap(wafRules(l.rules)); code != "" {
			return errors.New(code)
		}
	}
	if err := s.o.Store.Delete(ctx, crowdsec.StoreKey); err != nil {
		s.o.Log.Error("crowdsec hub: stored set not dropped, it may come back at the next restart", "err", err)
	}
	now := s.now()
	ev := events.RepositoryUpdated{Repository: rules.RepoCrowdsec, Outcome: "reset", SetSource: crowdsec.SetNone}
	if !off {
		s.setCurrent(l)
		ev.SetSource, ev.IndexSHA256, ev.HubCommit, ev.RulesLoaded, ev.RulesSkipped = l.source, l.indexDigest, l.commit, len(l.rules), len(l.skipped)
	}
	onReset := s.noteReset(now)
	if tell && onReset != nil {
		onReset(now)
	}
	s.saveStatus(ctx)
	s.emit(now, ev, nil, nil, nil)
	s.o.Log.Info("crowdsec rules reset to the image snapshot", "state", s.cfg().State, "loaded", ev.RulesLoaded)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// noteReset records a reset made here or on a node of the group, drops what
// the group must no longer hold, and returns onReset for the call outside mu.
func (s *Source) noteReset(now time.Time) func(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Failing = false
	// The index of before is neither handed to the group any more nor
	// taken back from it (share.go).
	s.share = nil
	if now.After(s.resetAt) {
		s.resetAt = now
	}
	return s.onReset
}
