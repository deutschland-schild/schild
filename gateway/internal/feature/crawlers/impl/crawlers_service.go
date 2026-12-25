package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// CrawlersService is the crawler control of one config:
//
//   - Start puts the bot catalogue of the config in force
//   - SetPolicy changes the policy of a website, for the dashboard and the agent API
//   - TakePolicies takes the policies of the group
//
// The hot path asks the embedded CrawlersState, which outlives a reload.
type CrawlersService struct {
	*CrawlersState

	// dependencies
	core modules.SchildCore

	// of Connect
	bots   bots.Bots // nil without schild.bots
	store  *store.Store
	events event_log.EventLog
	audit  audit_log.AuditLog
}

func NewCrawlersService(core modules.SchildCore, state *CrawlersState) *CrawlersService {
	return &CrawlersService{CrawlersState: state, core: core}
}

func (s *CrawlersService) Connect(builtModules modules.BuiltModules) (err error) {
	if s.bots, err = builtModules.FindOrAbsent[bots.Bots](nil); err != nil {
		return err
	}
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	s.store = found.Database()
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.useMetrics(with.Metrics(), s.core.Log)
	if s.events, err = builtModules.FindOrAbsent(event_log.NoEventLog); err != nil {
		return err
	}
	s.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.store))
	return err
}

// Load reads the policies from schild.db. At a reload the state has them already. The
// policies are in force after Start, with the bot catalogue of this config.
func (s *CrawlersService) Load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	policies := NewPersistentCrawlersState()
	stored, err := s.store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return fmt.Errorf("crawler policies: %w", err)
	default:
		if err := json.Unmarshal(stored, policies); err != nil {
			return fmt.Errorf("crawler policies: %w", err)
		}
		if policies.Entries == nil {
			policies.Entries = map[string]*crawlers.StoredPolicy{}
		}
	}
	s.ReplacePolicies(policies)
	s.loaded = true
	return nil
}

func (*CrawlersService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*CrawlersService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start puts the bot catalogue of this config in force. Until then CrawlersState has the
// catalogue of the config before, which works the same.
func (s *CrawlersService) Start() {
	if s.bots == nil && len(s.CurrentPolicies().Entries) > 0 {
		s.core.Log.Warn("crawler policy: this build has no bot catalogue (module schild.bots), so the crawler rules block nothing")
	}
	if unknown := s.useBotCatalogue(s.bots); len(unknown) > 0 {
		s.core.Log.Warn("crawler policy: rules for bots the catalogue no longer knows are dropped; the next change stores the policy without them", "bots", unknown)
	}
}

// Stop has nothing to end: nothing runs by itself.
func (s *CrawlersService) Stop() {}

// HasSettings reports whether a website has a policy that a reload could leave
// behind. One that blocks nothing does not count: nobody would miss it.
func (s *CrawlersService) HasSettings(website string) bool { return s.CompiledPolicyOf(website) != nil }

// SetPolicy changes the policy of a website. next gets the stored policy and returns the new
// one, which is in force before SetPolicy returns. A validation error is a *FieldError of
// contract/crawlers; its Field "website" means that not every request of the website runs
// through schild.
func (s *CrawlersService) SetPolicy(ctx context.Context, website string, next func(current cc.Policy) (cc.Policy, error), change crawlers.PolicyChange) (*crawlers.StoredPolicy, error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	known, ok := s.core.Websites().Website(website)
	if !ok {
		return nil, crawlers.ErrUnknownWebsite
	}
	if known.Protection != websites.Protected {
		return nil, &cc.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	current := s.CurrentPolicies()
	var old cc.Policy
	if stored := current.Entries[website]; stored != nil {
		old = stored.Policy.Clone()
	}
	policy, err := next(old)
	if err != nil {
		return nil, err
	}
	if err := policy.Check(s.IsKnownBot); err != nil {
		return nil, err
	}
	policy = policy.Normalize()
	now := time.Now().UTC()
	changed := current.clone()
	stored := &crawlers.StoredPolicy{Policy: policy, UpdatedAt: now, Actor: change.Actor, User: change.User, TokenID: change.TokenID, TokenLabel: change.TokenLabel}
	changed.Entries[website] = stored
	if err := s.storePolicies(ctx, changed, website, old, policy, change); err != nil {
		return nil, fmt.Errorf("crawler policy not stored: %w", err)
	}
	s.ReplacePolicies(changed)
	wire := policy.Wire()
	s.events.Emit(events.CrawlerPolicySet, now, events.CrawlerPolicyChange{Website: website, Categories: wire.Categories, Bots: wire.Bots,
		Impersonators: wire.Impersonators, Preset: change.Preset, Actor: change.Actor, User: change.User, TokenID: change.TokenID, TokenLabel: change.TokenLabel, Reason: change.Reason},
		event_log.Index{Site: website, Summary: "crawler policy of " + website + " set"})
	s.core.Log.Info("crawler policy set", "website", website, "actor", change.Actor, "blocks", policy.Blocks(), "preset", change.Preset)
	return stored, nil
}

// storePolicies writes policies, in which the one of website went from old to policy, with its
// audit entry crawlers.set: the policy as the API shows it, and the preset it came from.
func (s *CrawlersService) storePolicies(ctx context.Context, policies *PersistentCrawlersState, website string, old, policy cc.Policy, change crawlers.PolicyChange) error {
	value, err := json.Marshal(policies)
	if err != nil {
		return err
	}
	before, after := audit_log.AsMap(old.Wire()), audit_log.AsMap(policy.Wire())
	// A preset that leaves the policy as it is changes nothing.
	if change.Preset != "" && !reflect.DeepEqual(before, after) {
		after["preset"] = change.Preset
	}
	auditEntries := func(origin audit_log.Origin) []audit_log.AuditEntry {
		if origin.Reason == "" {
			origin.Reason = change.Reason
		}
		return audit_log.One("crawlers.set", website, website, before, after)(origin)
	}
	return s.audit.Change(ctx, auditEntries, func(ctx context.Context) error { return s.store.Put(ctx, StoreKey, value) })
}

var (
	_ modules.SchildService                = (*CrawlersService)(nil)
	_ modules.ConnectsToOthers             = (*CrawlersService)(nil)
	_ modules.LoadsStoredState             = (*CrawlersService)(nil)
	_ modules.HasWebsiteSettings           = (*CrawlersService)(nil)
	_ crawlers.CalledFromHotPath           = (*CrawlersService)(nil)
	_ dashboard.ProvidesDashboardEndpoints = (*CrawlersService)(nil)
	_ agentapi.ProvidesAgentEndpoints      = (*CrawlersService)(nil)
	_ cluster.ProvidesSharedValues         = (*CrawlersService)(nil)
)
