package impl

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/firewall"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// agentAPIInput is the body of setAgentAPI: enabled, or reset true.
type agentAPIInput struct {
	Enabled *bool `json:"enabled,omitempty"`
	Reset   *bool `json:"reset,omitempty"`
}

// agentAPI is the module with the agent API, nil in a build without it.
func (s *DashboardService) agentAPI() agentapi.HasSwitch {
	if s.core.Services == nil {
		return nil
	}
	m, _, _ := modules.Find[agentapi.HasSwitch](s.core.Services()) // two are refused with their config
	return m
}

func (s *DashboardService) agentAPIState(ctx context.Context) agentapi.Switch {
	if m := s.agentAPI(); m != nil {
		return m.AgentAPISwitch(ctx)
	}
	return agentapi.Switch{Source: "config", Listen: contractapi.DefaultListen}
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
// the config (FEAT-13, ADR-0007). Session and CSRF, no password: a token is still needed
// for every call, and tokens come from the host only.
func (s *DashboardService) setAgentAPI(w http.ResponseWriter, r *http.Request) {
	var in agentAPIInput
	if !decode(w, r, &in) {
		return
	}
	reset := in.Reset != nil && *in.Reset
	if (in.Enabled == nil) == !reset || (in.Reset != nil && !reset) {
		invalid(w, "Entweder enabled oder reset: true.", dashboard.FieldError{Pointer: "/enabled", Detail: "genau eines von enabled und reset"})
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
	case errors.Is(err, agentapi.ErrListen):
		problem(w, http.StatusConflict, "conflict", "Die Agent-API ließ sich auf "+st.Listen+" nicht öffnen. Der Port ist belegt, oder die Adresse ist außerhalb eines Containers nicht erlaubt. Der Schalter bleibt, wie er war.", nil)
		return
	case errors.Is(err, agentapi.ErrOffInConfig):
		problem(w, http.StatusConflict, "config_limit", "Die Agent-API ist in der Konfiguration ausgeschaltet (enabled: false beim Modul agentapi) und lässt sich nur dort wieder einschalten.", nil)
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// agentToken, agentCall and agentCallLog are the answer of listAgentCalls.
type agentToken struct {
	ID         string  `json:"id"`
	Scope      string  `json:"scope"`
	Label      string  `json:"label,omitempty"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  string  `json:"expires_at"`
	RevokedAt  *string `json:"revoked_at"`
	LastUsedAt *string `json:"last_used_at"`
}

type agentCall struct {
	TokenID string `json:"token_id"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Status  int    `json:"status"`
	Rows    int    `json:"rows"`
	Bytes   int64  `json:"bytes"`
}

type agentCallLog struct {
	Enabled    bool         `json:"enabled"`
	LogDays    int          `json:"log_days"`
	Tokens     []agentToken `json:"tokens"`
	Items      []agentCall  `json:"items"`
	NextCursor *string      `json:"next_cursor"`
}

var (
	tokenIDPattern   = regexp.MustCompile(`^tok_[0-9a-f]{12}$`)
	operationPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func (s *DashboardService) listAgentCalls(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	token := q.str("token", 16, tokenIDPattern)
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
	logDays := contractapi.DefaultLogDays // calls from before a build without the module
	if m := s.agentAPI(); m != nil {
		logDays = m.CallLogDays()
	}
	out := agentCallLog{Enabled: s.agentAPIState(r.Context()).Enabled, LogDays: logDays, Tokens: []agentToken{}, Items: []agentCall{}}
	ctx := r.Context()
	toks, err := s.store.ListAgentTokens(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	last, _ := s.store.LastAgentUse(ctx)
	for _, t := range toks {
		if len(out.Tokens) == 256 || !tokenIDPattern.MatchString(t.ID) {
			continue
		}
		info := agentToken{ID: t.ID, Scope: t.Scope, Label: t.Label, CreatedAt: timeText(t.Created), ExpiresAt: timeText(t.Expires), RevokedAt: timeTextOrNil(t.RevokedAt)}
		if len(info.Label) > 64 {
			info.Label = info.Label[:64]
		}
		if u, ok := last[t.ID]; ok {
			info.LastUsedAt = timeTextOrNil(u)
		}
		out.Tokens = append(out.Tokens, info)
	}
	calls, seqs, err := s.store.AgentCallsInRange(ctx, from, to, token, cursor, limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(calls) > limit {
		calls, seqs = calls[:limit], seqs[:limit]
		out.NextCursor = nextCursor(seqs[len(seqs)-1])
	}
	for _, c := range calls {
		if !tokenIDPattern.MatchString(c.TokenID) || !operationPattern.MatchString(c.Op) {
			continue
		}
		out.Items = append(out.Items, agentCall{TokenID: c.TokenID, Time: timeText(c.Time), Op: c.Op, Status: min(max(c.Status, 100), 599), Rows: max(c.Rows, 0), Bytes: max(c.Bytes, 0)})
	}
	writeJSON(w, 200, out)
}
