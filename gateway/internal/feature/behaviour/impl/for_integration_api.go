package impl

import (
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/decisions"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// ReleaseResult is the answer of releaseBlock.
type ReleaseResult struct {
	Incident decisions.Incident `json:"incident"`
	Released bool               `json:"released"`
}

func (m *BehaviourService) IntegrationEndpoints() []integrationapi.Endpoint {
	return []integrationapi.Endpoint{
		{Method: "POST", Path: "/blocks/{incident}/release", Operation: "releaseBlock", Capability: contract.CapBlocksRelease, Change: "block.lift", Handler: m.releaseBlock},
	}
}

func (m *BehaviourService) releaseBlock(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	incident, err := decisions.ParseIncident(strings.ToUpper(strings.TrimSpace(r.PathValue("incident"))))
	if err != nil {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "incident must be a valid incident number (e.g. K7QM-2D4X).")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !integrationapi.ReadBody(w, r, &req) {
		return
	}
	if !integrationapi.ReasonOK(req.Reason) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	found, released, err := m.ReleaseIncident(ctx, c.Website, incident)
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not release block.")
		return
	}
	if !found {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such incident for this website.")
		return
	}
	integrationapi.WriteJSON(w, ReleaseResult{Incident: incident, Released: released})
}
