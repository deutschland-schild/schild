package humancheck

import (
	"errors"
	"net/http"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

var _ dashboard.HasRoutes = (*Service)(nil)

// setByDashboard is the Actor of a policy set in the dashboard.
const setByDashboard = "dashboard"

// DashboardRoutes are the operations of the browser check in the dashboard API.
func (s *Service) DashboardRoutes() []dashboard.Route {
	return []dashboard.Route{
		{Method: "GET", Path: "/websites/{website}/human-check", Operation: "getHumanCheck", Handler: s.dashboardGet},
		{Method: "PUT", Path: "/websites/{website}/human-check", Operation: "setHumanCheck", Handler: s.dashboardSet},
		{Method: "DELETE", Path: "/websites/{website}/human-check", Operation: "removeHumanCheck", Handler: s.dashboardRemove},
	}
}

// HumanCheckPolicyView is the browser verification policy of a website in the API.
type HumanCheckPolicyView struct {
	Mode              string         `json:"mode"`
	UnderAttack       hc.UnderAttack `json:"under_attack"`
	UnderAttackActive bool           `json:"under_attack_active"`
	Except            []string       `json:"except,omitempty"`
	ClearanceTTLS     int            `json:"clearance_ttl_s"`
	Difficulty        int            `json:"difficulty"`
	UpdatedAt         string         `json:"updated_at,omitempty"`
	Actor             string         `json:"actor,omitempty"`
}

// WebsiteHumanCheck (HumanCheckState in the OpenAPI file) is the response of GET, PUT and DELETE /websites/{website}/human-check.
type WebsiteHumanCheck struct {
	Website string               `json:"website"`
	Policy  HumanCheckPolicyView `json:"policy"`
	Counts  Counters             `json:"counts"`
}

// HumanCheckInput is the request body of PUT /websites/{website}/human-check.
type HumanCheckInput struct {
	Mode          string         `json:"mode"`
	UnderAttack   hc.UnderAttack `json:"under_attack,omitempty"`
	Except        []string       `json:"except,omitempty"`
	ClearanceTTLS int            `json:"clearance_ttl_s,omitempty"`
	Difficulty    int            `json:"difficulty,omitempty"`
}

func (s *Service) dashboardState(website string, e *Entry) WebsiteHumanCheck {
	p := hc.Policy{
		Website:       website,
		Mode:          hc.ModeOff,
		UnderAttack:   hc.UnderAttack{Scope: hc.UnderAttackOff},
		ClearanceTTLS: hc.DefaultClearanceS,
		Difficulty:    hc.DefaultDifficulty,
	}
	var updatedAt, actor string
	if e != nil {
		p = e.Policy
		if p.UnderAttack.Scope == "" {
			p.UnderAttack.Scope = hc.UnderAttackOff
		}
		if p.ClearanceTTLS == 0 {
			p.ClearanceTTLS = hc.DefaultClearanceS
		}
		if p.Difficulty == 0 {
			p.Difficulty = hc.DefaultDifficulty
		}
		updatedAt = e.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")
		actor = e.Actor
	}
	return WebsiteHumanCheck{
		Website: website,
		Policy: HumanCheckPolicyView{
			Mode:              p.Mode,
			UnderAttack:       p.UnderAttack,
			UnderAttackActive: p.UnderAttack.Active(time.Now().UTC()),
			Except:            p.Except,
			ClearanceTTLS:     p.ClearanceTTLS,
			Difficulty:        p.Difficulty,
			UpdatedAt:         updatedAt,
			Actor:             actor,
		},
		Counts: s.Counts(),
	}
}

func (s *Service) dashboardGet(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardState(c.Website.ID, s.Lookup(c.Website.ID)))
}

func (s *Service) dashboardSet(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in HumanCheckInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	e, err := s.SetPolicy(r.Context(), c.Website.ID, hc.Policy{Mode: in.Mode, UnderAttack: in.UnderAttack, Except: in.Except,
		ClearanceTTLS: in.ClearanceTTLS, Difficulty: in.Difficulty}, setByDashboard, c.User)
	var fe *hc.FieldError
	switch {
	case errors.As(err, &fe):
		dashboard.Invalid(w, fe.Error(), dashboard.FieldError{Pointer: "/" + fe.Field, Detail: fe.Msg})
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
	default:
		dashboard.WriteJSON(w, http.StatusOK, s.dashboardState(c.Website.ID, e))
	}
}

func (s *Service) dashboardRemove(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	if err := s.RemovePolicy(r.Context(), c.Website.ID); err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardState(c.Website.ID, nil))
}
