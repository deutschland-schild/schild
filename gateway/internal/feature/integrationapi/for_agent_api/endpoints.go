package for_agent_api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// maxBody bounds the body of a write.
const maxBody = 1 << 10

// portalKeyInfo is the public view of a portal key in the Agent API.
// It never includes the secret, hash, or session signing key.
type portalKeyInfo struct {
	ID           string              `json:"id"`
	Label        string              `json:"label"`
	AllWebsites  bool                `json:"all_websites"`
	Websites     []string            `json:"websites"`
	Capabilities []string            `json:"capabilities"`
	PerWebsite   map[string][]string `json:"per_website"`
	CreatedAt    string              `json:"created_at"`
	ExpiresAt    string              `json:"expires_at"`
	Revoked      bool                `json:"revoked"`
}

// portalKeyList is the answer of listAgentPortalKeys.
type portalKeyList struct {
	Items []portalKeyInfo `json:"items"`
}

type portalKeyEndpoints struct {
	portalKeys integrationapi.PortalKeys
}

// Endpoints are there with the listener of the integration API closed too.
func Endpoints(portalKeys integrationapi.PortalKeys) []agentapi.Endpoint {
	e := &portalKeyEndpoints{portalKeys: portalKeys}
	endpoint := func(method, path, op string, h http.HandlerFunc) agentapi.Endpoint {
		return agentapi.Endpoint{Method: method, Path: path, Operation: op, Handler: h, Writes: method != http.MethodGet, Scope: contractapi.ScopePortalWrite,
			NoScope: "This token may not manage portal keys. Create one on the host: schild token add --scope portal:write --expires 90d --label NAME"}
	}
	return []agentapi.Endpoint{
		endpoint("GET", "/portal-keys", "listAgentPortalKeys", e.list),
		endpoint("PUT", "/portal-keys/{key}/websites/{website}", contractapi.OpSetPortalKeyWebsite, e.setRights),
		endpoint("DELETE", "/portal-keys/{key}/websites/{website}", contractapi.OpResetPortalKeyWebsite, e.resetRights),
		endpoint("PUT", "/portal-keys/data-from/{website}", contractapi.OpSetWebsiteDataFrom, e.setDataFrom),
	}
}

func (e *portalKeyEndpoints) list(w http.ResponseWriter, r *http.Request) {
	keys, err := e.portalKeys.PortalKeys(r.Context())
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not read portal keys.")
		return
	}
	out := portalKeyList{Items: make([]portalKeyInfo, 0, len(keys))}
	for _, k := range keys {
		out.Items = append(out.Items, toPortalKeyInfo(k))
	}
	integrationapi.WriteJSON(w, out)
}

func (e *portalKeyEndpoints) setRights(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	var req struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req); err != nil {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Body must be JSON with capabilities.")
		return
	}
	caps, err := integration.CheckCapabilities(req.Capabilities)
	if err != nil {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	updated, err := e.portalKeys.SetRights(r.Context(), keyID, website, caps)
	if errors.Is(err, integrationapi.ErrWebsiteNotCovered) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "This portal key does not cover website "+website+".")
		return
	}
	answerWithKey(w, updated, err)
}

func (e *portalKeyEndpoints) resetRights(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	updated, err := e.portalKeys.ResetRights(r.Context(), keyID, website)
	answerWithKey(w, updated, err)
}

func answerWithKey(w http.ResponseWriter, updated *portal_api_keys.Key, err error) {
	switch {
	case errors.Is(err, integrationapi.ErrNoSuchKey):
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such portal key.")
	case err != nil:
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not update portal key.")
	default:
		integrationapi.WriteJSON(w, toPortalKeyInfo(*updated))
	}
}

func (e *portalKeyEndpoints) setDataFrom(w http.ResponseWriter, r *http.Request) {
	website := r.PathValue("website")
	if website == "" || len(website) > 253 {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Invalid website id.")
		return
	}
	var req struct {
		From string `json:"from"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req); err != nil {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Body must be JSON with from.")
		return
	}
	stored, err := e.portalKeys.SetDataFrom(r.Context(), website, req.From)
	if errors.Is(err, integrationapi.ErrInvalidDataFrom) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "from must be 'now', an RFC 3339 timestamp, or empty.")
		return
	}
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store data_from.")
		return
	}
	var dataFrom *string
	if stored != "" {
		dataFrom = &stored
	}
	integrationapi.WriteJSON(w, map[string]any{"website": website, "data_from": dataFrom})
}

func toPortalKeyInfo(k portal_api_keys.Key) portalKeyInfo {
	ws := k.Websites
	if ws == nil {
		ws = []string{}
	}
	caps := k.Allow
	if caps == nil {
		caps = []string{}
	}
	pw := map[string][]string{}
	for site, list := range k.PerWebsite {
		pw[site] = list
	}
	return portalKeyInfo{
		ID:           k.ID,
		Label:        k.Label,
		AllWebsites:  k.AllWebsites,
		Websites:     ws,
		Capabilities: caps,
		PerWebsite:   pw,
		CreatedAt:    k.Created,
		ExpiresAt:    k.Expires,
		Revoked:      k.Revoked != "",
	}
}
