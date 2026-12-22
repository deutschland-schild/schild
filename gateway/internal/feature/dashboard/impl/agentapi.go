package impl

import (
	"context"
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

type AgentAPISwitch = dashboard.AgentAPISwitch

// AgentAPIInput is the body of setAgentAPI: enabled, or reset true.
type AgentAPIInput struct {
	Enabled *bool `json:"enabled,omitempty"`
	Reset   *bool `json:"reset,omitempty"`
}

// agentAPI is the module with the agent API, nil in a build without it.
func (s *DashboardService) agentAPI() dashboard.SwitchesAgentAPI {
	if s.core.Services == nil {
		return nil
	}
	m, _, _ := modules.Find[dashboard.SwitchesAgentAPI](s.core) // two are refused with their config
	return m
}

func (s *DashboardService) agentAPIState(ctx context.Context) AgentAPISwitch {
	if m := s.agentAPI(); m != nil {
		return m.AgentAPISwitch(ctx)
	}
	c := s.Config().AgentAPI
	return AgentAPISwitch{ConfigEnabled: c.On(), Source: "config", Listen: c.Listen}
}

// firewallState is the last report of `schild firewall run`; ok is false while
// no firewall has called.
func (s *DashboardService) firewallState() (last firewall.Report, ok bool) {
	if m := s.agentAPI(); m != nil {
		return m.FirewallState()
	}
	return last, false
}

func (s *DashboardService) getAgentAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.agentAPIState(r.Context()))
}

// setAgentAPI switches the agent API on or off, or gives the switch back to
// schild.yaml (FEAT-13, ADR-0007). Session and CSRF, no password: a token is still needed
// for every call, and tokens come from the host only.
func (s *DashboardService) setAgentAPI(w http.ResponseWriter, r *http.Request) {
	var in AgentAPIInput
	if !decode(w, r, &in) {
		return
	}
	reset := in.Reset != nil && *in.Reset
	if (in.Enabled == nil) == !reset || (in.Reset != nil && !reset) {
		invalid(w, "Entweder enabled oder reset: true.", FieldError{Pointer: "/enabled", Detail: "genau eines von enabled und reset"})
		return
	}
	m := s.agentAPI()
	if m == nil {
		problem(w, http.StatusConflict, "conflict", "Die Agent-API lässt sich auf diesem Server nicht im Dashboard schalten.", nil)
		return
	}
	user := ""
	if se := sessionOf(r); se != nil {
		user = se.User
	}
	st, err := m.SetAgentAPI(r.Context(), in.Enabled, user)
	switch {
	case errors.Is(err, dashboard.ErrAgentAPIListen):
		problem(w, http.StatusConflict, "conflict", "Die Agent-API ließ sich auf "+st.Listen+" nicht öffnen. Der Port ist belegt, oder die Adresse ist außerhalb eines Containers nicht erlaubt. Der Schalter bleibt, wie er war.", nil)
		return
	case errors.Is(err, dashboard.ErrAgentAPIConfigOff):
		problem(w, http.StatusConflict, "config_limit", "Die Agent-API ist in schild.yaml ausgeschaltet (agent_api.enabled: false) und lässt sich nur dort wieder einschalten.", nil)
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}
