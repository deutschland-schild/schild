package for_dashboard_api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// WebsiteHumanCheck is the response of GET, PUT and DELETE /websites/{website}/human-check.
type WebsiteHumanCheck struct {
	Website string                        `json:"website"`
	Policy  HumanCheckPolicyView          `json:"policy"`
	Counts  humancheck.HumanCheckCounters `json:"counts"`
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

type humanCheckEndpoints struct {
	policies humancheck.HumanCheckPolicies
	log      *slog.Logger
}

// setBy is who sets a policy here, as it is stored.
const setBy = "dashboard"

// Endpoints log the errors that are not the caller's.
func Endpoints(policies humancheck.HumanCheckPolicies, log *slog.Logger) []dashboard.Endpoint {
	e := &humanCheckEndpoints{policies: policies, log: log}
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/human-check", Operation: "getHumanCheck", Handler: e.get},
		{Method: "PUT", Path: "/websites/{website}/human-check", Operation: "setHumanCheck", Handler: e.set},
		{Method: "DELETE", Path: "/websites/{website}/human-check", Operation: "removeHumanCheck", Handler: e.remove},
	}
}

func (e *humanCheckEndpoints) get(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, e.view(c.Website.ID))
}

func (e *humanCheckEndpoints) set(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in humanCheckInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	_, err := e.policies.SetPolicy(r.Context(), c.Website.ID, hc.Policy{Mode: in.Mode, UnderAttack: in.UnderAttack, Except: in.Except,
		ClearanceTTLS: in.ClearanceTTLS, Difficulty: in.Difficulty}, setBy, c.User)
	var fieldError *hc.FieldError
	switch {
	case errors.As(err, &fieldError):
		dashboard.Invalid(w, fieldError.Error(), dashboard.FieldError{Pointer: "/" + fieldError.Field, Detail: fieldError.Msg})
	case err != nil:
		dashboard.Internal(w, e.log, err)
	default:
		dashboard.WriteJSON(w, http.StatusOK, e.view(c.Website.ID))
	}
}

func (e *humanCheckEndpoints) remove(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	if err := e.policies.RemovePolicy(r.Context(), c.Website.ID); err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, e.view(c.Website.ID))
}

func (e *humanCheckEndpoints) view(website string) WebsiteHumanCheck {
	stored := e.policies.PolicyOf(website)
	view := HumanCheckPolicyView{
		Mode:              stored.Policy.Mode,
		UnderAttack:       stored.Policy.UnderAttack,
		UnderAttackActive: stored.Policy.UnderAttack.Active(time.Now().UTC()),
		Except:            stored.Policy.Except,
		ClearanceTTLS:     stored.Policy.ClearanceTTLS,
		Difficulty:        stored.Policy.Difficulty,
		Actor:             stored.Actor,
	}
	if !stored.UpdatedAt.IsZero() {
		view.UpdatedAt = stored.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	return WebsiteHumanCheck{Website: website, Policy: view, Counts: e.policies.Counts()}
}
