package impl

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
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
	*registry.Registry
	Engine   *engine.Engine
	Composer *registry.Composer
	core     modules.SchildCore

	mu    sync.Mutex
	users int    // the configs that run
	stop  func() // ends the updates of the hub
}

// Open loads the repositories and builds the first WAF.
func Open(ctx context.Context, c modules.SchildCore) (*WAFState, error) {
	cfg := c.Config()
	base := engine.Config{BodyLimit: int64(cfg.WAF.RequestBodyLimitBytes), ArgsLimit: waf.DefaultLimits.Args}
	var err error
	if base.Exceptions, err = c.ForWAF.Exceptions(); err != nil {
		return nil, err
	}
	s := &WAFState{Engine: &engine.Engine{}, core: c}
	s.Composer = registry.NewComposer(s.Engine, base, c.Log, c.Metrics)
	start := time.Now()
	s.Registry, err = registry.New(ctx, registry.Options{Store: c.Store, Composer: s.Composer, Settings: c.ForWAF.Settings, Events: c.Events, Log: c.Log, Metrics: c.Metrics,
		Now: c.ForWAF.Now, Mode: c.ForWAF.Mode, Hits: c.ForWAF.Hits, CRSVersion: buildinfo.CRSVersion, OnLocal: c.ForWAF.OnLocal, Websites: c.ForWAF.Websites})
	if err != nil {
		return nil, err
	}
	s.Prepare(ctx)
	if err := s.Registry.Start(); err != nil {
		return nil, fmt.Errorf("build WAF: %w", err)
	}
	c.Log.Info("WAF ready", "crs", cfg.Rules.CRS.State, "crs_version", buildinfo.CRSVersion, "crowdsec", cfg.Rules.Crowdsec.State,
		"local", cfg.Rules.Local.State, "local_rules", s.LocalRules(), "build", time.Since(start).Round(time.Millisecond))
	c.Metrics.BaselineProtection.Set(0)
	if cfg.Rules.CRS.State != rules.StateOff {
		c.Metrics.BaselineProtection.Set(1)
	}
	s.Registry.Hub().AroundCheck(func(ctx context.Context, check func()) {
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

// Hub lets the group hand on the index one node downloaded.
func (s *WAFState) Hub() modules.HubOfGroup { return s.Registry.Hub() }

// use starts the updates of the hub with the first config that runs, leave
// ends them with the last one. A reload does not disturb their schedule.
func (s *WAFState) use() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users++; s.users > 1 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for s.updateHub(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	s.stop = func() {
		cancel()
		<-ended
	}
}

func (s *WAFState) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users--; s.users == 0 {
		s.stop()
	}
}

// updateHub updates the crowdsec rules until ctx ends and reports whether it
// panicked: they are data from outside, and may neither take the proxy down
// nor stop for good without a trace.
func (s *WAFState) updateHub(ctx context.Context) (panicked bool) {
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

// Service is the module in one config: the WAFState of the gateway while the
// config runs.
type Service struct {
	*WAFState
	started bool
}

func NewService(s *WAFState) *Service { return &Service{WAFState: s} }

func (s *Service) Start() {
	s.started = true
	s.use()
}

// Stop also comes for a config that never started: it must not count that one.
func (s *Service) Stop() {
	if s.started {
		s.started = false
		s.leave()
	}
}

var (
	_ modules.SchildService = (*Service)(nil)
	_ modules.Rules         = (*Service)(nil)
)
