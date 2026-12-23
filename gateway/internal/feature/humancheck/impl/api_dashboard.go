package impl

import (
	"errors"
	"net/http"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// WebsiteHumanCheck is the response of GET, PUT and DELETE /websites/{website}/human-check.
type WebsiteHumanCheck struct {
	Website string               `json:"website"`
	Policy  HumanCheckPolicyView `json:"policy"`
	Counts  HumanCheckCounters   `json:"counts"`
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

// humanCheckInput is the request body of PUT /websites/{website}/human-check.
type humanCheckInput struct {
	Mode          string         `json:"mode"`
	UnderAttack   hc.UnderAttack `json:"under_attack,omitempty"`
	Except        []string       `json:"except,omitempty"`
	ClearanceTTLS int            `json:"clearance_ttl_s,omitempty"`
	Difficulty    int            `json:"difficulty,omitempty"`
}

// setByDashboard is the Actor of a policy set in the dashboard.
const setByDashboard = "dashboard"

func (s *HumanCheckService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/human-check", Operation: "getHumanCheck", Handler: s.dashboardGet},
		{Method: "PUT", Path: "/websites/{website}/human-check", Operation: "setHumanCheck", Handler: s.dashboardSet},
		{Method: "DELETE", Path: "/websites/{website}/human-check", Operation: "removeHumanCheck", Handler: s.dashboardRemove},
	}
}

func (s *HumanCheckService) dashboardGet(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardView(c.Website.ID, s.Lookup(c.Website.ID)))
}

func (s *HumanCheckService) dashboardSet(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in humanCheckInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	stored, err := s.SetPolicy(r.Context(), c.Website.ID, hc.Policy{Mode: in.Mode, UnderAttack: in.UnderAttack, Except: in.Except,
		ClearanceTTLS: in.ClearanceTTLS, Difficulty: in.Difficulty}, setByDashboard, c.User)
	var fieldError *hc.FieldError
	switch {
	case errors.As(err, &fieldError):
		dashboard.Invalid(w, fieldError.Error(), dashboard.FieldError{Pointer: "/" + fieldError.Field, Detail: fieldError.Msg})
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
	default:
		dashboard.WriteJSON(w, http.StatusOK, s.dashboardView(c.Website.ID, stored))
	}
}

func (s *HumanCheckService) dashboardRemove(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	if err := s.RemovePolicy(r.Context(), c.Website.ID); err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardView(c.Website.ID, nil))
}

func (s *HumanCheckService) dashboardView(website string, stored *StoredHumanCheckPolicy) WebsiteHumanCheck {
	policy := hc.Policy{
		Website:       website,
		Mode:          hc.ModeOff,
		UnderAttack:   hc.UnderAttack{Scope: hc.UnderAttackOff},
		ClearanceTTLS: hc.DefaultClearanceS,
		Difficulty:    hc.DefaultDifficulty,
	}
	var updatedAt, actor string
	if stored != nil {
		policy = stored.Policy
		if policy.UnderAttack.Scope == "" {
			policy.UnderAttack.Scope = hc.UnderAttackOff
		}
		if policy.ClearanceTTLS == 0 {
			policy.ClearanceTTLS = hc.DefaultClearanceS
		}
		if policy.Difficulty == 0 {
			policy.Difficulty = hc.DefaultDifficulty
		}
		updatedAt = stored.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")
		actor = stored.Actor
	}
	return WebsiteHumanCheck{
		Website: website,
		Policy: HumanCheckPolicyView{
			Mode:              policy.Mode,
			UnderAttack:       policy.UnderAttack,
			UnderAttackActive: policy.UnderAttack.Active(time.Now().UTC()),
			Except:            policy.Except,
			ClearanceTTLS:     policy.ClearanceTTLS,
			Difficulty:        policy.Difficulty,
			UpdatedAt:         updatedAt,
			Actor:             actor,
		},
		Counts: s.counts(),
	}
}

var _ dashboard.ProvidesDashboardEndpoints = (*HumanCheckService)(nil)
