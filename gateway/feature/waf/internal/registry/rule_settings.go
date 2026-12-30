package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// RuleOwnersKey is the row of schild.db with who set the mode of each rule repository
// (ADR-0004).
const RuleOwnersKey = "rules_mode_by_v1"

// ruleSettings are the settings of the rule repositories: those of the config, with what
// people changed since, which it stores.
type ruleSettings struct {
	// dependencies
	store *store.Store
	audit audit_log.RecordsChanges
	// told is called after each change.
	told func(ctx context.Context)

	// state
	base    atomic.Pointer[config.WAFConfig]
	changes atomic.Pointer[config.WAFRuntimeConfig]
	// last is what inForce made of the two when it saw them last.
	last atomic.Pointer[settingsInForce]
	// changeLock is held from the reading of changes to the storing of new ones.
	changeLock sync.Mutex
	// dropped: what is stored cannot be used, and nobody has changed a setting since.
	dropped atomic.Bool
}

// settingsInForce are the settings made of base and changes. Nobody changes them.
type settingsInForce struct {
	base    *config.WAFConfig
	changes *config.WAFRuntimeConfig
	config.WAFConfig
}

// loadRuleSettings reads the changes from schild.db. Those that cannot be used are not
// applied, and the config counts (FEAT-12).
func loadRuleSettings(ctx context.Context, o RuleRegistryOptions) (*ruleSettings, error) {
	s := &ruleSettings{store: o.Store, audit: o.Audit, told: o.SettingsChanged}
	s.base.Store(&o.Config)
	stored, fromBefore, err := storedRuntimeConfig(ctx, o.Store)
	if err != nil {
		return nil, err
	}
	changes, err := config.ParseWAFRuntimeConfig(stored)
	if err != nil {
		o.Log.Warn(droppedMsg, "err", err)
		s.dropped.Store(true)
	} else if fromBefore {
		if err := s.put(ctx, changes); err != nil {
			return nil, err
		}
	}
	s.changes.Store(&changes)
	return s, nil
}

// storedRows is schild.db (store.Store), or what stands for it in a check before a start.
type storedRows interface {
	// GetOrNil returns the row of key, nil when there is none.
	GetOrNil(ctx context.Context, key string) ([]byte, error)
}

// storedRuntimeConfig returns the row waf.RuntimeConfigKey, nil for no change. While there is
// none, it is what a version before stored in the part rules of the settings overlay, and
// fromBefore is true.
func storedRuntimeConfig(ctx context.Context, rows storedRows) (stored json.RawMessage, fromBefore bool, err error) {
	stored, err = rows.GetOrNil(ctx, waf.RuntimeConfigKey)
	if err != nil {
		return nil, false, fmt.Errorf("settings of the rules: %w", err)
	}
	if stored != nil {
		return stored, false, nil
	}
	raw, err := rows.GetOrNil(ctx, "settings_overlay_v1")
	if err != nil {
		return nil, false, fmt.Errorf("settings of the rules: %w", err)
	}
	if raw == nil {
		return nil, false, nil
	}
	var overlay struct {
		Rules json.RawMessage `json:"rules"`
	}
	if json.Unmarshal(raw, &overlay) != nil {
		return nil, false, nil // the core does not apply such an overlay either
	}
	return overlay.Rules, len(overlay.Rules) > 0, nil
}

const droppedMsg = "settings of the rules saved in the dashboard (modes, CRS) cannot be used and are NOT applied: the config counts. " +
	"Check the rules in the dashboard and set them again"

// CheckStoredSettings says why the changes in schild.db would not be applied.
func CheckStoredSettings(ctx context.Context, rows storedRows) error {
	stored, _, err := storedRuntimeConfig(ctx, rows)
	if err != nil {
		return err
	}
	if _, err := config.ParseWAFRuntimeConfig(stored); err != nil {
		return fmt.Errorf("%s (%w)", droppedMsg, err)
	}
	return nil
}

// put stores changes. The row stays when there is none any more: without it the changes
// of a version before would be taken again.
func (s *ruleSettings) put(ctx context.Context, changes config.WAFRuntimeConfig) error {
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	return s.store.Put(ctx, waf.RuntimeConfigKey, raw)
}

// inForce is asked for every request: it is two reads until one of the two changes.
func (s *ruleSettings) inForce() *settingsInForce {
	base, changes := s.base.Load(), s.changes.Load()
	if last := s.last.Load(); last != nil && last.base == base && last.changes == changes {
		return last
	}
	now := &settingsInForce{base: base, changes: changes, WAFConfig: base.With(*changes)}
	s.last.Store(now)
	return now
}

// SettingsWithChanges are the settings that apply now, and what people changed. A change has no
// effect where the config sets a value.
func (r *RuleRegistry) SettingsWithChanges() (now config.WAFConfig, changes config.WAFRuntimeConfig) {
	s := r.settings.inForce()
	return s.WAFConfig, *s.changes
}

// modes returns the mode of a repository in the config and the one people chose, each
// none without one.
func (s *settingsInForce) modes(repository rules.Repository) (base, changed rules.EnforcementMode) {
	return s.base.EnforcementMode(repository), s.changes.EnforcementMode(repository)
}

// owners are who set the mode of each repository.
func (s *ruleSettings) owners(ctx context.Context) map[string]ruleset.Owner {
	o := map[string]ruleset.Owner{}
	if raw, err := s.store.Get(ctx, RuleOwnersKey); err == nil {
		_ = json.Unmarshal(raw, &o)
	}
	return o
}

// setEnforcementMode stores the mode owner chose, or takes the one people chose back with reset.
func (s *ruleSettings) setEnforcementMode(ctx context.Context, repository rules.Repository, mode rules.EnforcementMode, reset bool, owner ruleset.Owner) error {
	if reset {
		mode = rules.EnforcementMode{}
	}
	return s.change(ctx, repository, func(c *config.WAFRuntimeConfig) { c.SetEnforcementMode(repository, mode) }, func(ctx context.Context) error {
		owners := s.owners(ctx)
		if delete(owners, repository.String()); !reset {
			owners[repository.String()] = owner
		}
		raw, err := json.Marshal(owners)
		if err != nil {
			return err
		}
		return s.store.Put(ctx, RuleOwnersKey, raw)
	})
}

// setInConfig says whether v has another value than the config for what the config sets.
func (s *ruleSettings) setInConfig(v ruleset.CRSSettings) bool {
	crs := s.base.Load().CRS
	other := func(fixed, wanted int) bool { return fixed != 0 && wanted != 0 && wanted != fixed }
	return other(crs.ParanoiaLevel, v.ParanoiaLevel) || other(crs.InboundAnomalyThreshold, v.InboundAnomalyThreshold)
}

// setCRS replaces the values of the CRS people chose. Zero takes one back.
func (s *ruleSettings) setCRS(ctx context.Context, v ruleset.CRSSettings) error {
	chosen := func(n int) *int {
		if n == 0 {
			return nil
		}
		return &n
	}
	return s.change(ctx, rules.RepoCRS, func(c *config.WAFRuntimeConfig) {
		c.CRS.ParanoiaLevel, c.CRS.InboundAnomalyThreshold = chosen(v.ParanoiaLevel), chosen(v.InboundAnomalyThreshold)
	}, func(context.Context) error { return nil })
}

// change is the one write of the settings, for the dashboard and the agent API alike. It
// stores what edit makes of the changes so far, and what with stores, together with the
// entry of the audit log. Then they are in force.
func (s *ruleSettings) change(ctx context.Context, repository rules.Repository, edit func(*config.WAFRuntimeConfig), with func(ctx context.Context) error) error {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	base, changes := s.base.Load(), *s.changes.Load()
	before := base.With(changes)
	edit(&changes)
	if err := changes.Check(); err != nil {
		return err
	}
	entry := audit_log.One("rule_repository.set", repository.String(), "", auditState(before, repository), auditState(base.With(changes), repository))
	if err := s.audit.Change(ctx, entry, func(ctx context.Context) error {
		if err := s.put(ctx, changes); err != nil {
			return err
		}
		return with(ctx)
	}); err != nil {
		return err
	}
	s.use(ctx, changes)
	return nil
}

func (s *ruleSettings) use(ctx context.Context, changes config.WAFRuntimeConfig) {
	s.changes.Store(&changes)
	s.dropped.Store(false)
	if s.told != nil {
		s.told(ctx)
	}
}

// TakeShared stores the changes of the group in place of old, those of this gateway, and
// reports whether other settings are in force with them. Changes this gateway cannot use
// are not stored.
func (r *RuleRegistry) TakeShared(ctx context.Context, old, shared []byte) (differs bool, err error) {
	changes, err := config.ParseWAFRuntimeConfig(shared)
	if err != nil {
		return false, err
	}
	s := r.settings
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	if err := s.store.Swap(ctx, waf.RuntimeConfigKey, old, shared); err != nil {
		return false, err
	}
	before := r.SettingsText()
	s.use(ctx, changes)
	return r.SettingsText() != before, nil
}

// auditState is what rule_repository.set records of a repository: its mode and, for the
// CRS, paranoia level and threshold, as they are in force.
func auditState(c config.WAFConfig, repository rules.Repository) map[string]any {
	m := map[string]any{"mode": c.EnforcementMode(repository).String()}
	if repository == rules.RepoCRS {
		m["paranoia_level"], m["inbound_anomaly_threshold"] = c.CRS.ParanoiaLevel, c.CRS.InboundAnomalyThreshold
	}
	return m
}

// UseConfig takes over the settings of a new config. If a concurrent dashboard or agent
// switch crossed effective off between CheckChangedSettings and ComeIntoForce, UseConfig
// keeps the previous base and returns an error so the effective mode never disagrees with
// the compiled rule engine.
func (r *RuleRegistry) UseConfig(base config.WAFConfig) error {
	r.writeLock.Lock()
	defer r.writeLock.Unlock()
	r.settings.changeLock.Lock()
	defer r.settings.changeLock.Unlock()
	if changed := changedSettingsLocked(*r.settings.base.Load(), *r.settings.changes.Load(), base); len(changed) > 0 {
		return fmt.Errorf("concurrent mode switch invalidated reload (%s)", strings.Join(changed, ", "))
	}
	r.settings.base.Store(&base)
	return nil
}

// ChangedSettings names the settings that are others with the config next, sorted. A
// default written out is no change. Repository modes may switch live between detect and
// block; crossing effective off (accounting for dashboard overrides) needs a rule rebuild
// and is refused.
func (r *RuleRegistry) ChangedSettings(next config.WAFConfig) []string {
	r.writeLock.Lock()
	r.settings.changeLock.Lock()
	base := *r.settings.base.Load()
	changes := *r.settings.changes.Load()
	r.settings.changeLock.Unlock()
	r.writeLock.Unlock()
	return changedSettingsLocked(base, changes, next)
}

func changedSettingsLocked(base config.WAFConfig, changes config.WAFRuntimeConfig, next config.WAFConfig) []string {
	none := config.WAFRuntimeConfig{}
	now, then := flatSettings(base.With(none)), flatSettings(next.With(none))
	beforeEff := base.With(changes)
	afterEff := next.With(changes)
	var changed []string
	for _, key := range slices.Sorted(maps.Keys(now)) {
		if repo, ok := liveModeRepository(key); ok {
			if (beforeEff.EnforcementMode(repo) == rules.EnforcementOff) != (afterEff.EnforcementMode(repo) == rules.EnforcementOff) {
				changed = append(changed, key)
			}
			continue
		}
		if now[key] != then[key] {
			changed = append(changed, key)
		}
	}
	return changed
}

func liveModeRepository(key string) (rules.Repository, bool) {
	switch key {
	case "crs.mode":
		return rules.RepoCRS, true
	case "crowdsec.mode":
		return rules.RepoCrowdsec, true
	case "local.mode":
		return rules.RepoLocal, true
	default:
		return rules.Repository{}, false
	}
}

// flatSettings are the settings by their key, e.g. crs.mode, each as JSON.
func flatSettings(c config.WAFConfig) map[string]string {
	raw, _ := json.Marshal(c) // of texts, numbers and lists
	var all map[string]json.RawMessage
	_ = json.Unmarshal(raw, &all)
	flat := map[string]string{}
	for repository, value := range all {
		var settings map[string]json.RawMessage
		if json.Unmarshal(value, &settings) != nil {
			flat[repository] = string(value) // a limit of the inspections, which no repository has
			continue
		}
		for key, value := range settings {
			if string(value) == "null" {
				value = json.RawMessage("[]") // a list that is not set is an empty one
			}
			flat[repository+"."+key] = string(value)
		}
	}
	return flat
}

// EnforcementMode is the mode in force of a repository: the config counts before what people chose.
func (r *RuleRegistry) EnforcementMode(repository rules.Repository) rules.EnforcementMode {
	return r.settings.inForce().EnforcementMode(repository)
}

func (r *RuleRegistry) CRSSettings() ruleset.CRSSettings {
	crs := r.settings.inForce().CRS
	return ruleset.CRSSettings{ParanoiaLevel: crs.ParanoiaLevel, InboundAnomalyThreshold: crs.InboundAnomalyThreshold}
}

// SettingsText are all settings in force as JSON.
func (r *RuleRegistry) SettingsText() string {
	raw, _ := json.Marshal(r.settings.inForce().WAFConfig) // of texts, numbers and lists
	return string(raw)
}

func (r *RuleRegistry) SettingsDropped() bool { return r.settings.dropped.Load() }

// crowdsecSettings are those of the source of the crowdsec rules.
func (r *RuleRegistry) crowdsecSettings() waf.CrowdsecSettings {
	c := r.settings.inForce().Crowdsec
	return waf.CrowdsecSettings{Mode: c.Mode, AutoUpdate: *c.AutoUpdate, AutoUpdateIntervalS: duration_settings.In(c.AutoUpdateInterval, time.Second), Pin: c.Pin, DisabledRules: c.DisabledRules, SettlingS: duration_settings.In(*c.Settling, time.Second)}
}
