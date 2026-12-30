package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/agent_api"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// switchKey is the key of the switch in schild.db.
const switchKey = "agent_api_v1"

// persistentSwitchState is the switch as schild.db holds it (FEAT-13, ADR-0007),
// and who follows it.
type persistentSwitchState struct {
	mu sync.Mutex // around a change and the listener that follows
	// overlay is what the dashboard set, nil: the setting enabled decides.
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
		log.Warn("agent API: the stored switch is not readable; the config decides", "err", err)
		return
	}
	p.overlay = o
}

// on: enabled false in the settings is final, the dashboard cannot switch the
// agent API on against it. Called with mu held, as source.
func (p *persistentSwitchState) on(s *AgentAPIService) bool {
	return s.apiConfig.On() && (p.overlay == nil || p.overlay.Enabled)
}

func (p *persistentSwitchState) source(s *AgentAPIService) author.Kind {
	if p.overlay != nil && s.apiConfig.On() {
		return author.Dashboard
	}
	return author.Config
}

// follower is the instance whose listener follows a change made through s: a
// reload may have put another one in its place. Called with the lock of the
// switch held.
func (s *AgentAPIService) follower() *AgentAPIService {
	if f := s.agentSwitch.serving; f != nil {
		return f
	}
	return s
}

// AgentAPISwitch is getAgentAPI of the dashboard.
func (s *AgentAPIService) AgentAPISwitch(ctx context.Context) agent_api.Switch {
	s.agentSwitch.mu.Lock()
	defer s.agentSwitch.mu.Unlock()
	return s.follower().switchNow(ctx)
}

// CallLogDays is for the call log in the dashboard (listAgentCalls).
func (s *AgentAPIService) CallLogDays() int {
	return duration_settings.In(s.apiConfig.KeepLog, duration_settings.Day)
}

// switchNow is AgentAPISwitch with the lock of the switch held.
func (s *AgentAPIService) switchNow(ctx context.Context) agent_api.Switch {
	c := s.apiConfig
	st := agent_api.Switch{Enabled: s.agentSwitch.on(s), ConfigEnabled: c.On(), Source: s.agentSwitch.source(s),
		Listen: c.Listen, Listening: s.listener.server != nil, Error: s.listener.lastErr}
	if o := s.agentSwitch.overlay; o != nil && c.On() {
		t := formatTime(o.UpdatedAt)
		st.UpdatedAt = &t
		if o.User != "" {
			st.Actor = &o.User
		}
	}
	now := time.Now()
	toks, _ := s.store.ListAgentTokens(ctx)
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
func (s *AgentAPIService) SetAgentAPI(ctx context.Context, enabled *bool, user string) (agent_api.Switch, error) {
	s.agentSwitch.mu.Lock()
	defer s.agentSwitch.mu.Unlock()
	follower := s.follower()
	before, beforeSource := s.agentSwitch.on(follower), s.agentSwitch.source(follower)
	next, source := follower.apiConfig.On(), author.Config
	if enabled != nil && *enabled && !next {
		return follower.switchNow(ctx), agent_api.ErrOffInConfig
	}
	var overlay *switchOverlay
	if enabled != nil {
		next, source = next && *enabled, author.Dashboard
		overlay = &switchOverlay{Enabled: next, UpdatedAt: time.Now().UTC().Truncate(time.Second), User: user}
	}
	if next && s.agentSwitch.serving != nil {
		if err := follower.listener.open(follower); err != nil {
			return follower.switchNow(ctx), fmt.Errorf("%w: %s", agent_api.ErrListen, follower.apiConfig.Listen)
		}
	}
	entries := audit_log.One("agent_api.set", "agent_api", "", map[string]any{"enabled": before, "source": beforeSource}, map[string]any{"enabled": next, "source": source})
	if err := s.auditLog.Change(ctx, entries, func(ctx context.Context) error { return storeOverlay(ctx, s.store, overlay) }); err != nil {
		// Not stored: the listener goes back to what holds.
		if next && !before {
			follower.listener.close(s.log)
		}
		return agent_api.Switch{}, err
	}
	s.agentSwitch.overlay = overlay
	if !next {
		follower.listener.close(s.log)
	}
	if next != before || enabled == nil {
		s.log.Info("agent API switched", "enabled", next, "source", s.agentSwitch.source(follower), "user", user)
	}
	return follower.switchNow(ctx), nil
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
