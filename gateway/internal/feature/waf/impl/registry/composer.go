package registry

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
)

// Composer owns the running WAF configuration of every repository. Every
// change builds a new instance outside the lock and swaps it atomically; a
// build that fails changes nothing, and a build that another change overtook
// starts again with that change, so no swap undoes another (ADR-0003). Requests
// in flight keep the instance they started with (B07).
type Composer struct {
	// dependencies
	engine *engine.Engine
	log    *slog.Logger
	// afterBuild runs between the build and the commit of a rebuild (tests).
	afterBuild func()

	// state
	configLock sync.Mutex // guards the fields below
	cfg        engine.Config
	// builds counts the swaps, so a build that ran outside the lock can tell
	// that another change moved on meanwhile.
	builds  uint64
	metrics *metrics.Metrics // nil until UseMetrics
}

// hubBuilder is the composer as internal/feature/waf_crowdsec sees it: the crowdsec rules
// enter the WAF through the same build and swap as every other change.
type hubBuilder struct{ composer *Composer }

// preparedHub is an instance of prepare with crowdsec rules, and what commit needs with it.
type preparedHub struct {
	composer   *Composer
	instance   *engine.Instance
	generation uint64
	rules      []waf.HubRule
}

// Id ranges of the repositories (ADR-0004). local takes everything else.
const (
	crsMin, crsMax         = 900000, 999999
	builtinMin, builtinMax = 200000, 200099 // the engine's own rules, part of crs
)

// errIDRange: a rule has an id outside the range of its repository.
var errIDRange = errors.New("ruleset: rule id outside the range of its repository")

// NewComposer returns a composer. cfg holds the engine limits and the agent
// exceptions; the repositories add their rules before Start.
func NewComposer(engine *engine.Engine, cfg engine.Config, log *slog.Logger) *Composer {
	if log == nil {
		log = slog.Default()
	}
	return &Composer{engine: engine, cfg: cfg, log: log}
}

// changeFirstConfig takes effect with Start, and only before it.
func (c *Composer) changeFirstConfig(change func(*engine.Config)) {
	c.configLock.Lock()
	change(&c.cfg)
	c.configLock.Unlock()
}

// Config returns a copy of the running configuration.
func (c *Composer) Config() engine.Config {
	c.configLock.Lock()
	defer c.configLock.Unlock()
	return c.cfg
}

// Start builds the first WAF instance. A start never fails because of the
// crowdsec rules (FEAT-02): without them the gateway runs with CRS and local
// rules (baseline protection). Local rules that do not build stop the start.
func (c *Composer) Start() error {
	c.configLock.Lock()
	defer c.configLock.Unlock()
	inst, err := build(c.cfg)
	if err != nil && len(c.cfg.Hub) > 0 {
		c.log.Error("WAF does not build with the crowdsec rules, starting without them", "err", err)
		c.cfg.Hub = nil
		inst, err = build(c.cfg)
	}
	if err != nil {
		return err
	}
	c.swapLocked(inst)
	return nil
}

// prepare compiles an instance with change applied, outside the lock: the
// compile may take seconds and must not hold up the dashboard. Hand the
// result to commit with the same change.
func (c *Composer) prepare(change func(*engine.Config)) (*engine.Instance, uint64, error) {
	c.configLock.Lock()
	cfg := c.cfg
	change(&cfg)
	gen := c.builds
	c.configLock.Unlock()
	inst, err := build(cfg)
	return inst, gen, err
}

// commit swaps in an instance of prepare. false: another swap came first,
// inst is released and the caller builds again, or it would undo that swap.
func (c *Composer) commit(inst *engine.Instance, gen uint64, change func(*engine.Config)) bool {
	c.configLock.Lock()
	defer c.configLock.Unlock()
	if gen != c.builds {
		inst.Close()
		return false
	}
	change(&c.cfg)
	c.swapLocked(inst)
	return true
}

// rebuild applies change and swaps the result in, trying again when another
// change came first. A build that fails changes nothing, the running instance
// goes on.
func (c *Composer) rebuild(change func(*engine.Config)) (*engine.Instance, error) {
	for range 3 {
		inst, gen, err := c.prepare(change)
		if err != nil {
			return nil, err
		}
		if c.afterBuild != nil {
			c.afterBuild()
		}
		if c.commit(inst, gen, change) {
			return inst, nil
		}
	}
	return nil, ruleset.ErrBusy
}

// SetExceptions builds an instance with new agent exceptions and swaps it in
// (ADR-0006). A build that fails changes nothing.
func (c *Composer) SetExceptions(text string) (*engine.Instance, error) {
	return c.rebuild(func(cfg *engine.Config) { cfg.Exceptions = text })
}

func (c *Composer) swapLocked(inst *engine.Instance) {
	c.engine.Swap(inst)
	c.builds++
	if c.metrics != nil {
		c.metrics.RuleSwaps.Inc()
		c.metrics.RuleSwapSeconds.Observe(inst.BuildTime.Seconds())
	}
}

// UseMetrics counts the swaps in m from now on. Called before Start, so that the first
// rules count too.
func (c *Composer) UseMetrics(m *metrics.Metrics) {
	c.configLock.Lock()
	defer c.configLock.Unlock()
	c.metrics = m
}

// HubBuilder returns the composer as the builder of internal/feature/waf_crowdsec.
func (c *Composer) HubBuilder() waf_crowdsec.Builder { return hubBuilder{c} }

func (b hubBuilder) SetHub(h []waf.HubRule) { b.composer.changeFirstConfig(setHub(h)) }

func (b hubBuilder) HubLoaded() int { return len(b.composer.Config().Hub) }

func (b hubBuilder) PrepareHub(h []waf.HubRule) (waf_crowdsec.PreparedRules, error) {
	inst, gen, err := b.composer.prepare(setHub(h))
	if err != nil {
		return nil, err
	}
	return preparedHub{composer: b.composer, instance: inst, generation: gen, rules: h}, nil
}

func (p preparedHub) Commit() bool {
	return p.composer.commit(p.instance, p.generation, setHub(p.rules))
}

func (p preparedHub) Close() { p.instance.Close() }

func setHub(h []waf.HubRule) func(*engine.Config) { return func(cfg *engine.Config) { cfg.Hub = h } }

func build(cfg engine.Config) (*engine.Instance, error) {
	if err := checkIDRanges(cfg); err != nil {
		return nil, err
	}
	return engine.Build(cfg)
}

// checkIDRanges checks that every repository keeps to its id range: local
// rules outside the others, agent exceptions in theirs, crowdsec rules in
// theirs. The CRS brings its own ids.
func checkIDRanges(cfg engine.Config) error {
	for id := range engine.LocalRuleKinds(cfg.LocalRules) {
		if owner := rangeOf(id); owner != "" {
			return fmt.Errorf("%w: local rule %d is in the range of %s", errIDRange, id, owner)
		}
	}
	for id := range engine.LocalRuleKinds(cfg.Exceptions) {
		if id < agentapi.ExceptionIDMin || id > agentapi.ExceptionIDMax {
			return fmt.Errorf("%w: agent exception %d", errIDRange, id)
		}
	}
	for i := range cfg.Hub {
		r := &cfg.Hub[i]
		for g := range r.Groups {
			if id := r.BaseID + g; id < contract.HubRuleIDMin || id > contract.HubRuleIDMax {
				return fmt.Errorf("%w: crowdsec rule %s has id %d", errIDRange, r.Name, id)
			}
		}
	}
	return nil
}

// rangeOf names the repository that owns id, "" for local.
func rangeOf(id int) string {
	switch {
	case id >= crsMin && id <= crsMax, id >= builtinMin && id <= builtinMax:
		return "crs"
	case id >= contract.HubRuleIDMin && id <= contract.HubRuleIDMax:
		return "crowdsec"
	case id >= agentapi.ExceptionIDMin && id <= agentapi.ExceptionIDMax:
		return "agent exceptions"
	case id >= engine.NetworkMin && id <= engine.NetworkMax:
		return "the Schild network (reserved)"
	}
	return ""
}

var (
	_ waf_crowdsec.Builder       = hubBuilder{}
	_ waf_crowdsec.PreparedRules = preparedHub{}
)
