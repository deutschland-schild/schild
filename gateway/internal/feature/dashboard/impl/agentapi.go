package impl

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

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

// AgentTokenInfo, AgentCall and AgentCallLog are listAgentCalls.
type AgentTokenInfo struct {
	ID         string  `json:"id"`
	Scope      string  `json:"scope"`
	Label      string  `json:"label,omitempty"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  string  `json:"expires_at"`
	RevokedAt  *string `json:"revoked_at"`
	LastUsedAt *string `json:"last_used_at"`
}

type AgentCall struct {
	TokenID string `json:"token_id"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Status  int    `json:"status"`
	Rows    int    `json:"rows"`
	Bytes   int64  `json:"bytes"`
}

type AgentCallLog struct {
	Enabled    bool             `json:"enabled"`
	LogDays    int              `json:"log_days"`
	Tokens     []AgentTokenInfo `json:"tokens"`
	Items      []AgentCall      `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

var (
	tokenIDRe = regexp.MustCompile(`^tok_[0-9a-f]{12}$`)
	opRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func (s *DashboardService) listAgentCalls(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	token := q.str("token", 16, tokenIDRe)
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	now := s.now()
	if to.IsZero() {
		to = now.Add(time.Second)
	}
	if from.IsZero() {
		from = to.Add(-30 * 24 * time.Hour)
	}
	c := s.Config().AgentAPI
	out := AgentCallLog{Enabled: s.agentAPIState(r.Context()).Enabled, LogDays: min(max(c.LogDays, 1), 90), Tokens: []AgentTokenInfo{}, Items: []AgentCall{}}
	ctx := r.Context()
	toks, err := s.St.ListAgentTokens(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	last, _ := s.St.LastAgentUse(ctx)
	for _, t := range toks {
		if len(out.Tokens) == 256 || !tokenIDRe.MatchString(t.ID) {
			continue
		}
		info := AgentTokenInfo{ID: t.ID, Scope: t.Scope, Label: t.Label, CreatedAt: ts(t.Created), ExpiresAt: ts(t.Expires), RevokedAt: tsp(t.RevokedAt)}
		if len(info.Label) > 64 {
			info.Label = info.Label[:64]
		}
		if u, ok := last[t.ID]; ok {
			info.LastUsedAt = tsp(u)
		}
		out.Tokens = append(out.Tokens, info)
	}
	calls, seqs, err := s.St.AgentCallsInRange(ctx, from, to, token, cursor, limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(calls) > limit {
		calls, seqs = calls[:limit], seqs[:limit]
		out.NextCursor = nextCursor(seqs[len(seqs)-1])
	}
	for _, c := range calls {
		if !tokenIDRe.MatchString(c.TokenID) || !opRe.MatchString(c.Op) {
			continue
		}
		out.Items = append(out.Items, AgentCall{TokenID: c.TokenID, Time: ts(c.Time), Op: c.Op, Status: min(max(c.Status, 100), 599), Rows: max(c.Rows, 0), Bytes: max(c.Bytes, 0)})
	}
	writeJSON(w, 200, out)
}
