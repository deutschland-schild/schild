package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// switchKey is the key of the switch in schild.db. The core knows it by name
// too: a build without this module must not start with the switch on.
const switchKey = "agent_api_v1"

// persistentSwitchState is the switch as schild.db holds it (FEAT-13, ADR-0007),
// and who follows it.
type persistentSwitchState struct {
	mu sync.Mutex // around a change and the listener that follows
	// overlay is what the dashboard set, nil: schild.yaml decides.
	overlay *switchOverlay
	// serving has the listener that follows, nil before Start and in tests
	// without listeners: then a change is only stored.
	serving *AgentAPIService
}

type switchOverlay struct {
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
	User      string    `json:"user,omitempty"`
}

// decodeOverlay reads a stored switch. whole is false for a value without the
// field "enabled": a group shares the switch field by field, so for a moment a
// gateway holds a part of it, which says nothing about the switch.
func decodeOverlay(raw []byte) (o *switchOverlay, whole bool, err error) {
	var v struct {
		Enabled   *bool     `json:"enabled"`
		UpdatedAt time.Time `json:"updated_at"`
		User      string    `json:"user"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false, err
	}
	if v.Enabled == nil {
		return nil, false, nil
	}
	return &switchOverlay{Enabled: *v.Enabled, UpdatedAt: v.UpdatedAt, User: v.User}, true, nil
}

func (p *persistentSwitchState) load(ctx context.Context, st *store.Store, log *slog.Logger) {
	raw, err := st.Get(ctx, switchKey)
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	var o *switchOverlay
	if err == nil {
		o, _, err = decodeOverlay(raw)
	}
	if err != nil {
		log.Warn("agent API: the stored switch is not readable; schild.yaml decides", "err", err)
		return
	}
	p.overlay = o
}

// on: enabled false in schild.yaml is final, the dashboard cannot switch the
// agent API on against it. Called with mu held, as source.
func (p *persistentSwitchState) on(s *AgentAPIService) bool {
	return s.cfg().AgentAPI.On() && (p.overlay == nil || p.overlay.Enabled)
}

func (p *persistentSwitchState) source(s *AgentAPIService) string {
	if p.overlay != nil && s.cfg().AgentAPI.On() {
		return "dashboard"
	}
	return "config"
}

// follower is the instance whose listener follows a change made through s: a
// reload may have put another one in its place. Called with the lock of the
// switch held.
func (s *AgentAPIService) follower() *AgentAPIService {
	if f := s.toggle.serving; f != nil {
		return f
	}
	return s
}

// SharedKey is the key a group of gateways shares.
func (s *AgentAPIService) SharedKey() string { return switchKey }

// FollowShared brings the switch into force after another gateway of a group
// changed it (ADR-0010). enabled false in this gateway's schild.yaml stays final,
// as for its own dashboard.
func (s *AgentAPIService) FollowShared(_ context.Context, v []byte) {
	s.toggle.mu.Lock()
	defer s.toggle.mu.Unlock()
	var overlay *switchOverlay
	if len(v) > 0 {
		o, whole, err := decodeOverlay(v)
		if err != nil {
			s.log.Warn("agent API: the switch another node set is not readable; this node keeps its own")
			return
		}
		if !whole {
			return // what holds stays until the rest arrives
		}
		overlay = o
	}
	f := s.follower()
	before := s.toggle.on(f)
	s.toggle.overlay = overlay
	next := s.toggle.on(f)
	if next == before {
		return
	}
	if !next {
		f.listener.close(s.log)
	} else if s.toggle.serving != nil {
		if err := f.listener.open(f); err != nil {
			s.log.Error("agent API listener not started after another node switched it on (request handling is not affected)", "addr", f.cfg().AgentAPI.Listen, "err", err)
		}
	}
	s.log.Info("agent API switched by another node of the group", "enabled", next)
}

// AgentAPISwitch is getAgentAPI of the dashboard.
func (s *AgentAPIService) AgentAPISwitch(ctx context.Context) dashboard.AgentAPISwitch {
	s.toggle.mu.Lock()
	defer s.toggle.mu.Unlock()
	return s.follower().switchNow(ctx)
}

// switchNow is AgentAPISwitch with the lock of the switch held.
func (s *AgentAPIService) switchNow(ctx context.Context) dashboard.AgentAPISwitch {
	c := s.cfg().AgentAPI
	st := dashboard.AgentAPISwitch{Enabled: s.toggle.on(s), ConfigEnabled: c.On(), Source: s.toggle.source(s),
		Listen: c.Listen, Listening: s.listener.srv != nil, Error: s.listener.lastErr}
	if o := s.toggle.overlay; o != nil && c.On() {
		t := ts(o.UpdatedAt)
		st.UpdatedAt = &t
		if o.User != "" {
			st.Actor = &o.User
		}
	}
	now := time.Now()
	toks, _ := s.St.ListAgentTokens(ctx)
	for _, t := range toks {
		if !t.RevokedAt.IsZero() || !now.Before(t.Expires) {
			continue
		}
		st.ActiveTokens++
		if t.Scope == contractapi.ScopeFirewallSync {
			st.FirewallTokens++
		}
	}
	return st
}

// SetAgentAPI is setAgentAPI of the dashboard.
func (s *AgentAPIService) SetAgentAPI(ctx context.Context, enabled *bool, user string) (dashboard.AgentAPISwitch, error) {
	s.toggle.mu.Lock()
	defer s.toggle.mu.Unlock()
	f := s.follower()
	before, beforeSource := s.toggle.on(f), s.toggle.source(f)
	next, source := f.cfg().AgentAPI.On(), "config"
	if enabled != nil && *enabled && !next {
		return f.switchNow(ctx), dashboard.ErrAgentAPIConfigOff
	}
	var overlay *switchOverlay
	if enabled != nil {
		next, source = next && *enabled, "dashboard"
		overlay = &switchOverlay{Enabled: next, UpdatedAt: time.Now().UTC().Truncate(time.Second), User: user}
	}
	if next && s.toggle.serving != nil {
		if err := f.listener.open(f); err != nil {
			return f.switchNow(ctx), fmt.Errorf("%w: %s", dashboard.ErrAgentAPIListen, f.cfg().AgentAPI.Listen)
		}
	}
	entries := auditlog.One("agent_api.set", "agent_api", "", map[string]any{"enabled": before, "source": beforeSource}, map[string]any{"enabled": next, "source": source})
	if err := s.Audit.Change(ctx, entries, func(ctx context.Context) error { return storeOverlay(ctx, s.St, overlay) }); err != nil {
		// Not stored: the listener goes back to what holds.
		if next && !before {
			f.listener.close(s.log)
		}
		return dashboard.AgentAPISwitch{}, err
	}
	s.toggle.overlay = overlay
	if !next {
		f.listener.close(s.log)
	}
	if next != before || enabled == nil {
		s.log.Info("agent API switched", "enabled", next, "source", s.toggle.source(f), "user", user)
	}
	return f.switchNow(ctx), nil
}

func storeOverlay(ctx context.Context, st *store.Store, o *switchOverlay) error {
	if o == nil {
		return st.Delete(ctx, switchKey)
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return st.Put(ctx, switchKey, raw)
}

var (
	_ dashboard.SwitchesAgentAPI = (*AgentAPIService)(nil)
	_ modules.FollowsSharedKey   = (*AgentAPIService)(nil)
	_ modules.AnswersCalls       = (*AgentAPIService)(nil)
)
