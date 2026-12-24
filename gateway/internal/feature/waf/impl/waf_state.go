package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"runtime/debug"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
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
	core modules.SchildCore

	// instantiated
	*registry.RuleRegistry
	Engine      *engine.Engine
	Composer    *registry.Composer
	hubExchange *for_cluster.HubExchange

	// state
	runningConfigsLock sync.Mutex
	runningConfigs     int
	stopHubUpdates     func() // set by the first config that runs
}

// LoadWAFState reads the repositories and compiles the first rules. It fails when the
// rules of rules.d do not compile: a gateway without them would let requests pass that
// the operator blocks.
func LoadWAFState(ctx context.Context, settings config.WAFConfig, c modules.SchildCore) (*WAFState, error) {
	base := engine.Config{BodyLimit: int64(c.Config().WAF.RequestBodyLimitBytes), ArgsLimit: waf.DefaultLimits.Args}
	var err error
	if base.Exceptions, err = c.ForWAF.Exceptions(); err != nil {
		return nil, err
	}
	s := &WAFState{Engine: &engine.Engine{}, core: c}
	s.Composer = registry.NewComposer(s.Engine, base, c.Log, c.Metrics)
	start := time.Now()
	s.RuleRegistry, err = registry.NewRuleRegistry(ctx, registry.RuleRegistryOptions{Store: c.Store, Composer: s.Composer, Config: settings, Site: c.ForWAF.Config, Audit: c.Audit, SettingsChanged: c.ForWAF.SettingsChanged, Events: c.Events, Log: c.Log, Metrics: c.Metrics,
		Now: c.ForWAF.Now, Mode: c.ForWAF.Mode, Hits: c.ForWAF.Hits, CRSVersion: buildinfo.CRSVersion, OnLocal: c.ForWAF.OnLocal, Websites: c.ForWAF.Websites})
	if err != nil {
		return nil, err
	}
	s.Prepare(ctx)
	if err := s.RuleRegistry.Start(); err != nil {
		return nil, fmt.Errorf("build WAF: %w", err)
	}
	c.Log.Info("WAF ready", "crs", s.State(rules.RepoCRS), "crs_version", buildinfo.CRSVersion, "crowdsec", s.State(rules.RepoCrowdsec),
		"local", s.State(rules.RepoLocal), "local_rules", s.LocalRules(), "build", time.Since(start).Round(time.Millisecond))
	c.Metrics.BaselineProtection.Set(0)
	if s.State(rules.RepoCRS) != rules.StateOff {
		c.Metrics.BaselineProtection.Set(1)
	}
	s.hubExchange = for_cluster.NewHubExchange(s.RuleRegistry.Hub(), c.Store, c.Log)
	s.RuleRegistry.Hub().AroundCheck(func(ctx context.Context, check func()) {
		s.auditRulesLoaded(ctx, rules.RepoCrowdsec, "system:hub_update", check)
	})
	return s, nil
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

// ReloadLocal takes the files of rules.d after SIGHUP. The result is logged,
// counted and an event: nobody is there to read an error.
func (s *WAFState) ReloadLocal(ctx context.Context) {
	s.auditRulesLoaded(ctx, rules.RepoLocal, "system:sighup", func() { _, _ = s.Sync(ctx, rules.RepoLocal) })
}

// SetExceptions lets the app, which stores the exceptions, build them in.
func (s *WAFState) SetExceptions(text string) error {
	_, err := s.Composer.SetExceptions(text)
	return err
}

// ReloadShared follows a change of another node, which the store has already.
func (s *WAFState) ReloadShared(ctx context.Context) (crs bool, err error) {
	err = s.Reload(ctx)
	return s.Composer.Config().CRS, err
}

// addRunningConfig starts the updates of the hub with the first config that runs,
// removeRunningConfig ends them with the last one. A reload does not disturb their schedule.
func (s *WAFState) addRunningConfig() {
	s.runningConfigsLock.Lock()
	defer s.runningConfigsLock.Unlock()
	if s.runningConfigs++; s.runningConfigs > 1 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for s.updateHubRules(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	s.stopHubUpdates = func() {
		cancel()
		<-ended
	}
}

func (s *WAFState) removeRunningConfig() {
	s.runningConfigsLock.Lock()
	defer s.runningConfigsLock.Unlock()
	if s.runningConfigs--; s.runningConfigs == 0 {
		s.stopHubUpdates()
	}
}

// updateHubRules updates the crowdsec rules until ctx ends and reports whether it
// panicked: they are data from outside, and may neither take the proxy down
// nor stop for good without a trace.
func (s *WAFState) updateHubRules(ctx context.Context) (panicked bool) {
	defer func() {
		if p := recover(); p != nil {
			panicked = true
			s.core.Log.Error("background loop crashed, starts again in a minute (request handling is not affected)",
				"loop", "crowdsec", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	s.Run(ctx)
	return false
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
	if s.core.Audit == nil || (reflect.DeepEqual(before, after) && mark == s.ruleSetMark(repository)) {
		return
	}
	if err := s.core.Audit.Write(ctx, auditlog.Entry{Action: "rule_repository.sync", Operation: operation, Actor: auditlog.System(), Subject: repository.String(),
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
		h := sha256.Sum256([]byte(s.LocalText()))
		return hex.EncodeToString(h[:8])
	case v.Crowdsec != nil:
		return v.Crowdsec.SetSource + "/" + v.Crowdsec.IndexSHA256 + "/" + v.Crowdsec.HubCommit
	}
	return ""
}
