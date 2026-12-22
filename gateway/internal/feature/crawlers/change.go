package crawlers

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
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// ErrWebsite: the website is unknown here.
var ErrWebsite = errors.New("unknown website")

// Change is who changes a policy and why.
type Change struct {
	Preset                           string
	Actor, User, TokenID, TokenLabel string
	Reason                           string
}

// Service is crawler control in one config: what the gate asks, and the
// changes, which it stores. All that lasts longer is in CrawlersState.
type Service struct {
	*CrawlersState
	core modules.SchildCore
}

// NewService returns the crawler control of a config, on the policies of the
// gateway.
func NewService(core modules.SchildCore, c *CrawlersState) *Service {
	return &Service{CrawlersState: c, core: core}
}

// HasSettings reports whether a website has a policy that a reload could leave
// behind. One that blocks nothing does not count: nobody would miss it.
func (s *Service) HasSettings(website string) bool { return s.Lookup(website) != nil }

// Start takes the bot catalogue of this config. New does not: the module schild.bots
// may be made after this one. Until then CrawlersState has the catalogue of the
// config before, which works the same.
func (s *Service) Start() {
	b, ok, err := modules.Find[modules.Bots](s.core)
	if err != nil { // the gateway refuses such a config before it starts it
		s.core.Log.Error("crawler policy", "err", err)
	}
	if !ok && len(s.Current().Entries) > 0 {
		s.core.Log.Warn("crawler policy: this build has no bot catalogue (module schild.bots), so the crawler rules block nothing")
	}
	if unknown := s.UseBots(b); len(unknown) > 0 {
		s.core.Log.Warn("crawler policy: rules for bots the catalogue no longer knows are dropped; the next change stores the policy without them", "bots", unknown)
	}
}

// Stop has nothing to end: nothing runs by itself.
func (s *Service) Stop() {}

// Load returns the control with the policies in schild.db, and shows its
// counts in the metrics of the gateway. They are in force once a Service has
// started, with its bot catalogue. Without a policy that blocks something
// the gate pays one map lookup per request.
func Load(ctx context.Context, core modules.SchildCore) (*CrawlersState, error) {
	st := NewPersistentCrawlersState()
	raw, err := core.Store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("crawler policies: %w", err)
	default:
		if err := json.Unmarshal(raw, st); err != nil {
			return nil, fmt.Errorf("crawler policies: %w", err)
		}
		if st.Entries == nil {
			st.Entries = map[string]*Entry{}
		}
	}
	c := New(nil, time.Now())
	c.Set(st)
	c.registry = core.Metrics.Reg
	if err := c.registry.Register(Collector(c)); err != nil {
		core.Log.Warn("crawler policy: prometheus collector not registered", "err", err)
	}
	return c, nil
}

// SetPolicy changes the policy of a website with next (called with the
// stored policy). It is in force before it returns. A validation error is
// a *cc.FieldError; Field "website" means not every request of the website
// runs through schild.
func (s *Service) SetPolicy(ctx context.Context, website string, next func(cur cc.Policy) (cc.Policy, error), c Change) (*Entry, error) {
	s.changes.Lock()
	defer s.changes.Unlock()
	w, ok := s.core.Sites.View().Website(website)
	if !ok {
		return nil, ErrWebsite
	}
	if w.Protection != websites.Protected {
		return nil, &cc.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	cur := s.Current()
	var old cc.Policy
	if e := cur.Entries[website]; e != nil {
		old = e.Policy.Clone()
	}
	p, err := next(old)
	if err != nil {
		return nil, err
	}
	if err := p.Check(s.Known); err != nil {
		return nil, err
	}
	p = p.Normalize()
	now := time.Now().UTC()
	st := cur.Clone()
	e := &Entry{Policy: p, UpdatedAt: now, Actor: c.Actor, User: c.User, TokenID: c.TokenID, TokenLabel: c.TokenLabel}
	st.Entries[website] = e
	if err := s.store(ctx, st, website, old, p, c); err != nil {
		return nil, fmt.Errorf("crawler policy not stored: %w", err)
	}
	s.Set(st)
	wp := p.Wire()
	s.core.Events.Emit(events.CrawlerPolicySet, now, events.CrawlerPolicyChange{Website: website, Categories: wp.Categories, Bots: wp.Bots,
		Impersonators: wp.Impersonators, Preset: c.Preset, Actor: c.Actor, User: c.User, TokenID: c.TokenID, TokenLabel: c.TokenLabel, Reason: c.Reason},
		eventlog.Index{Site: website, Summary: "crawler policy of " + website + " set"})
	s.core.Log.Info("crawler policy set", "website", website, "actor", c.Actor, "blocks", p.Blocks(), "preset", c.Preset)
	return e, nil
}

// store writes st, in which the policy of website went from old to p, with
// its audit entry. What crawlers.set records: the policy as the API shows it,
// and the preset it came from.
func (s *Service) store(ctx context.Context, st *PersistentCrawlersState, website string, old, p cc.Policy, c Change) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	before, after := auditlog.AsMap(old.Wire()), auditlog.AsMap(p.Wire())
	// A preset that leaves the policy as it is changes nothing.
	if c.Preset != "" && !reflect.DeepEqual(before, after) {
		after["preset"] = c.Preset
	}
	entries := func(o auditlog.Origin) []auditlog.Entry {
		if o.Reason == "" {
			o.Reason = c.Reason
		}
		return auditlog.One("crawlers.set", website, website, before, after)(o)
	}
	return s.core.Audit.Change(ctx, entries, func(ctx context.Context) error { return s.core.Store.Put(ctx, StoreKey, raw) })
}

var _ modules.HasWebsiteSettings = (*Service)(nil)
