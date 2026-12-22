package humancheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// ErrWebsite: the website is unknown here.
var ErrWebsite = errors.New("unknown website")

// Service is the browser check in one config: what the gate asks, and the
// changes, which it stores. All that lasts longer is in HumanCheckState.
type Service struct {
	*HumanCheckState
	core modules.SchildCore
}

// NewService returns the browser check of a config, on the state of the gateway.
func NewService(core modules.SchildCore, g *HumanCheckState) *Service {
	return &Service{HumanCheckState: g, core: core}
}

// Start and Stop make the check a module: it has nothing that runs by itself.
func (s *Service) Start() {}

func (s *Service) Stop() {}

// HasSettings reports whether a website has a policy that a reload could leave
// behind.
func (s *Service) HasSettings(website string) bool { return s.Lookup(website) != nil }

// Load returns the check with the state in schild.db, which it makes at the
// first start. It rotates keys older than 24 h.
func Load(ctx context.Context, core modules.SchildCore) (*HumanCheckState, error) {
	now := time.Now().UTC()
	st := NewPersistentHumanCheckState(now)
	dirty := false
	raw, err := core.Store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
		dirty = true
	case err != nil:
		return nil, fmt.Errorf("human check: %w", err)
	default:
		if err := json.Unmarshal(raw, st); err != nil {
			return nil, fmt.Errorf("human check: %w", err)
		}
		if st.Entries == nil {
			st.Entries = map[string]*Entry{}
		}
		if !hc.ValidPrefix(st.Prefix) || len(st.ChallengeKey) == 0 || len(st.ClearanceKey) == 0 {
			fresh := NewPersistentHumanCheckState(now)
			if !hc.ValidPrefix(st.Prefix) {
				st.Prefix = fresh.Prefix
			}
			if len(st.ChallengeKey) == 0 {
				st.ChallengeKey = fresh.ChallengeKey
			}
			if len(st.ClearanceKey) == 0 {
				st.ClearanceKey = fresh.ClearanceKey
			}
			st.KeysRotatedAt = now
			dirty = true
		} else if now.Sub(st.KeysRotatedAt) >= KeyRotationInterval && !core.InGroup {
			// A node of a group does not rotate at its start: the group
			// rotates once for all (rotateKeys), or every node that restarts
			// would put the visitors of the others through the check again.
			st.RotateKeys(now)
			dirty = true
		}
	}
	s := NewService(core, New())
	if dirty {
		if err := s.store(ctx, st, nil); err != nil {
			return nil, fmt.Errorf("human check: %w", err)
		}
	}
	s.HumanCheckState.Store(st)
	return s.HumanCheckState, nil
}

// store writes next to schild.db with the entries of the change, then puts it
// in force. Called with mu held.
func (s *Service) store(ctx context.Context, next *PersistentHumanCheckState, entries func(o auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.core.Audit.Change(ctx, entries, func(ctx context.Context) error { return s.core.Store.Put(ctx, StoreKey, raw) }); err != nil {
		return err
	}
	s.HumanCheckState.Store(next)
	return nil
}

// policyState is what human_check.set and human_check.remove record of a
// policy.
func policyState(e *Entry) map[string]any {
	if e == nil {
		return nil
	}
	m := auditlog.AsMap(e.Policy)
	delete(m, "website")
	return m
}

// SetPolicy validates and stores the browser verification policy of website.
func (s *Service) SetPolicy(ctx context.Context, website string, p hc.Policy, actor, user string) (*Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.core.Sites.View().Website(website); !ok {
		return nil, ErrWebsite
	}
	now := time.Now().UTC()
	p.Website = website
	if p.Mode == "" {
		p.Mode = hc.ModeOff
	}
	if err := p.CheckShape(now); err != nil {
		return nil, err
	}
	next := s.Current().Clone()
	e := &Entry{Policy: p, UpdatedAt: now, Actor: actor, User: user}
	old := next.Entries[website]
	next.Entries[website] = e
	if err := s.store(ctx, next, auditlog.One("human_check.set", website, website, policyState(old), policyState(e))); err != nil {
		return nil, err
	}
	return e, nil
}

// RemovePolicy resets the browser verification policy of website to off.
func (s *Service) RemovePolicy(ctx context.Context, website string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.Current().Clone()
	old := next.Entries[website]
	delete(next.Entries, website)
	return s.store(ctx, next, auditlog.One("human_check.remove", website, website, policyState(old), nil))
}

var (
	_ modules.SchildService      = (*Service)(nil)
	_ modules.HasWebsiteSettings = (*Service)(nil)
)
