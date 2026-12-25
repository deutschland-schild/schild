package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/rule_exceptions"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// WAFState is the rule repositories of one gateway and the WAF built from them.
//
// It outlives a reload, and both configs share it while that lasts. The
// dashboard, the agent API, the host commands, the group, SIGHUP and the
// updates of the hub all change it, each by reading, building and then
// swapping. With one set for each config every such change would have to reach
// both sets in the same order; with one set a change made during a reload
// cannot get lost, and the rules never stop.
type WAFState struct {
	// dependencies
	core    modules.SchildCore
	metrics *metrics.Metrics // of the first config, see useMetrics

	// instantiated
	Engine       *engine.Engine
	hubExchange  *HubExchange
	rulesOfGroup *RulesOfGroup
	// inspector keeps the slots: an inspection that ran out of its time holds one until
	// it has stopped, also over a reload.
	inspector *request_inspection.Inspector
	// hits and times are counted since the start.
	hits  *ruleHits
	times *inspectionTimes
	// ownStates follow the config that runs.
	ownStates *ownStatesOfWebsites
	// nil until load
	*registry.RuleRegistry
	*rule_exceptions.RuleExceptions
	Composer *registry.Composer
	auditLog audit_log.AuditLog
	released released_clients.ReleasedClients

	// state
	usesMetrics        sync.Once
	hasLimits          bool // of the first config, see useEvaluationLimits
	runningConfigsLock sync.Mutex
	runningConfigs     int
	hubUpdates         background_loops.BackgroundLoops // from the first config that runs to the last
}

// NewWAFState has no rules until load.
func NewWAFState(c modules.SchildCore) *WAFState {
	s := &WAFState{Engine: &engine.Engine{}, hits: newRuleHits(), times: new(inspectionTimes), ownStates: &ownStatesOfWebsites{running: c.Websites}, core: c, hubExchange: NewHubExchange(c.Log), hubUpdates: background_loops.BackgroundLoops{Log: c.Log}}
	s.inspector = request_inspection.NewInspector(s)
	s.rulesOfGroup = newRulesOfGroup(s.buildStoredRules, c.Log)
	return s
}

// load reads the repositories and compiles the first rules. It fails when the rules of
// rules.d do not compile: a gateway without them would let requests pass that the operator
// blocks.
func (s *WAFState) load(ctx context.Context, settings config.WAFConfig, stored storage.Storage, eventLog events.EventLog, auditLog audit_log.AuditLog, hotPath hot_path.HotPath, released released_clients.ReleasedClients) error {
	s.auditLog, s.released = auditLog, released
	c, database := s.core, stored.Database()
	base := engine.Config{BodyLimit: hotPath.BodyLimit(), ArgsLimit: hard_limits.DefaultLimits.Args}
	var err error
	s.RuleExceptions = rule_exceptions.NewRuleExceptions(rule_exceptions.RuleExceptionsOptions{Database: database, Events: eventLog, Audit: auditLog, Websites: c.Websites, Log: c.Log, Rules: s})
	if base.Exceptions, err = s.LoadExceptions(ctx); err != nil {
		return err
	}
	s.Composer = registry.NewComposer(s.Engine, base, c.Log)
	s.Composer.UseMetrics(s.metrics)
	start := time.Now()
	s.RuleRegistry, err = registry.NewRuleRegistry(ctx, registry.RuleRegistryOptions{Store: database, Composer: s.Composer, Config: settings, Audit: auditLog, SettingsChanged: stored.RecordSettings, Events: eventLog, Log: c.Log,
		Mode: func() string { return c.Settings.Mode() }, Hits: s.hitsAndRequests(hotPath), CRSVersion: buildinfo.CRSVersion, OwnStates: s.ownStates.OfRunningWebsites})
	if err != nil {
		return err
	}
	s.Prepare(ctx)
	if err := s.RuleRegistry.Start(); err != nil {
		return fmt.Errorf("build WAF: %w", err)
	}
	c.Log.Info("WAF ready", "crs", s.State(rules.RepoCRS), "crs_version", buildinfo.CRSVersion, "crowdsec", s.State(rules.RepoCrowdsec),
		"local", s.State(rules.RepoLocal), "local_rules", s.LocalRules(), "build", time.Since(start).Round(time.Millisecond))
	s.RuleRegistry.UseMetrics(s.metrics)
	s.hubExchange.Use(s.RuleRegistry.Hub(), database)
	s.RuleRegistry.Hub().AroundCheck(func(ctx context.Context, check func()) {
		s.auditRulesLoaded(ctx, rules.RepoCrowdsec, "system:hub_update", check)
	})
	return nil
}

// hitsAndRequests gives the rule lists the hits by rule key and the requests of the last
// 24 h. The hot path of the first config counts the same requests as every later one.
func (s *WAFState) hitsAndRequests(hotPath hot_path.HotPath) func(now time.Time) (hits map[string]int64, requests int64) {
	return func(now time.Time) (map[string]int64, int64) {
		return s.hits.ofLastDay(now), hotPath.RequestCounts(now).Requests
	}
}

// useMetrics is called by every config before load. The metrics are the same in each, and
// requests already use them after the first.
func (s *WAFState) useMetrics(m *metrics.Metrics) {
	s.usesMetrics.Do(func() { s.metrics = m })
}

// useEvaluationLimits is called by every config before load, one after the other. Only the
// first one sets the limits.
func (s *WAFState) useEvaluationLimits(settings config.WAFConfig, memoryLimit int64) error {
	if s.hasLimits {
		return nil
	}
	if err := s.setEvaluationLimits(settings, memoryLimit); err != nil {
		return err
	}
	s.hasLimits = true
	return nil
}

// Destruct gives the compiled rules back. Requests on their way may still use them.
func (s *WAFState) Destruct() error {
	if inst := s.Engine.Current(); inst != nil {
		inst.Close()
	}
	return nil
}

// Instance is asked for every request, so a swap acts from the next one on.
func (s *WAFState) Instance() waf.Instance {
	if inst := s.Engine.Current(); inst != nil {
		return inst
	}
	return nil // and no interface around a nil pointer
}

// OwnStates are the states that the website sets itself in its site block.
func (s *WAFState) OwnStates(website string) rules.WebsiteStates {
	return s.ownStates.OfRunningWebsites()[website]
}

// Released says whether the operator released client from source.
func (s *WAFState) Released(client netip.Addr, source decisions.Source, now time.Time) bool {
	return s.released.Has(client, source, now)
}

func (s *WAFState) InspectionTime(share float64, now time.Time) (milliseconds float64, known bool) {
	milliseconds = s.times.quantile(share, now)
	return milliseconds, !math.IsNaN(milliseconds)
}

func (s *WAFState) EvaluationSlots() waf.EvaluationSlots {
	limits := s.inspector.EvalLimits()
	return waf.EvaluationSlots{Running: s.inspector.EvalStats().InFlight, Most: limits.MaxConcurrent, QueueWait: limits.QueueWait, Timeout: s.inspector.Timeout()}
}

// ReloadOnSignal takes the files of rules.d after SIGHUP. The result is logged,
// counted and an event: nobody is there to read an error.
func (s *WAFState) ReloadOnSignal(ctx context.Context) {
	s.auditRulesLoaded(ctx, rules.RepoLocal, "system:sighup", func() { _, _ = s.Sync(ctx, rules.RepoLocal) })
}

// SetExceptions builds the rules with other rule exceptions (rule_exceptions.BuiltRules).
func (s *WAFState) SetExceptions(text string) error {
	_, err := s.Composer.SetExceptions(text)
	return err
}

// buildStoredRules follows a change of another gateway, which the store has already. After an
// error the rules of before may still run, and the metric tells of those.
func (s *WAFState) buildStoredRules(ctx context.Context) error {
	err := s.Reload(ctx)
	active := 0.0
	if s.Composer.Config().CRS {
		active = 1
	}
	s.metrics.BaselineProtection.Set(active)
	return err
}

// addRunningConfig starts the updates of the hub with the first config that runs,
// removeRunningConfig ends them with the last one. A reload does not disturb their schedule.
func (s *WAFState) addRunningConfig() {
	s.runningConfigsLock.Lock()
	defer s.runningConfigsLock.Unlock()
	if s.runningConfigs++; s.runningConfigs > 1 {
		return
	}
	s.hubUpdates.Start(context.Background(), "crowdsec", s.Run)
}

func (s *WAFState) removeRunningConfig() {
	s.runningConfigsLock.Lock()
	defer s.runningConfigsLock.Unlock()
	if s.runningConfigs--; s.runningConfigs == 0 {
		s.hubUpdates.Stop()
	}
}

// auditRulesLoaded writes rule_repository.sync for rules the gateway loaded
// without a call: an update of the crowdsec rules in the background
// (system:hub_update) or rules.d after SIGHUP (system:sighup). load loads
// them; no entry when the rules that run are the same afterwards.
func (s *WAFState) auditRulesLoaded(ctx context.Context, repository rules.Repository, operation string, load func()) {
	before := s.ruleSetOf(repository)
	mark := s.ruleSetMark(repository)
	load()
	after := s.ruleSetOf(repository)
	if reflect.DeepEqual(before, after) && mark == s.ruleSetMark(repository) {
		return
	}
	if err := s.auditLog.Write(ctx, audit_log.AuditEntry{Action: "rule_repository.sync", Operation: operation, Actor: audit_log.System(), Subject: repository.String(),
		Before: before, After: after}); err != nil {
		s.core.Log.Error("audit log: loaded rules are not recorded; they run", "repository", repository, "err", err)
	}
}

// ruleSetOf is what the rule_repository actions record of the rules a
// repository runs.
func (s *WAFState) ruleSetOf(id rules.Repository) map[string]any {
	v, err := s.Repository(id)
	if err != nil {
		return nil
	}
	return v.AuditState()
}

// ruleSetMark names the set of rules a repository runs, so a new set with
// as many rules as the one before still counts as another one.
func (s *WAFState) ruleSetMark(repository rules.Repository) string {
	v, err := s.Repository(repository)
	if err != nil {
		return ""
	}
	switch {
	case repository == rules.RepoLocal:
		h := sha256.Sum256([]byte(s.LocalRulesText()))
		return hex.EncodeToString(h[:8])
	case v.Crowdsec != nil:
		return v.Crowdsec.SetSource + "/" + v.Crowdsec.IndexSHA256 + "/" + v.Crowdsec.HubCommit
	}
	return ""
}

var (
	_ waf.CalledFromHotPath      = (*WAFState)(nil)
	_ waf.WAF                    = (*WAFState)(nil)
	_ hot_path.FinishedStage     = (*WAFState)(nil)
	_ rule_exceptions.BuiltRules = (*WAFState)(nil)
)
