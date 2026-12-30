package internal

import (
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/decisions"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
)

// ReleaseResult is the answer of releaseBlock.
type ReleaseResult struct {
	Incident decisions.Incident `json:"incident"`
	Released bool               `json:"released"`
}

func (m *BehaviourService) IntegrationEndpoints() []integration_api.Endpoint {
	return []integration_api.Endpoint{
		{Method: "POST", Path: "/blocks/{incident}/release", Operation: "releaseBlock", Capability: contract.CapBlocksRelease, Change: "block.lift", Handler: m.releaseBlock},
	}
}

func (m *BehaviourService) releaseBlock(w http.ResponseWriter, r *http.Request, c integration_api.Call) {
	incident, err := decisions.ParseIncident(strings.ToUpper(strings.TrimSpace(r.PathValue("incident"))))
	if err != nil {
		integration_api.Problem(w, http.StatusBadRequest, "invalid", "incident must be a valid incident number (e.g. K7QM-2D4X).")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !integration_api.ReadBody(w, r, &req) {
		return
	}
	if !integration_api.ReasonOK(req.Reason) {
		integration_api.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integration_api.WithReason(r.Context(), req.Reason)
	found, released, err := m.ReleaseIncident(ctx, c.Website, incident)
	if err != nil {
		integration_api.Problem(w, http.StatusInternalServerError, "internal", "Could not release block.")
		return
	}
	if !found {
		integration_api.Problem(w, http.StatusNotFound, "not_found", "No such incident for this website.")
		return
	}
	integration_api.WriteJSON(w, ReleaseResult{Incident: incident, Released: released})
}
