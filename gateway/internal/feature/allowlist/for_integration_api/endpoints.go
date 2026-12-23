package for_integration_api

import (
	"errors"
	"net/http"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// PortalAllowlistEntry is an own IP of a website as the integration API shows it.
type PortalAllowlistEntry struct {
	ID        string `json:"id"`
	IP        string `json:"ip,omitempty"`
	CIDR      string `json:"cidr,omitempty"`
	Host      string `json:"host,omitempty"`
	Label     string `json:"label"`
	Level     string `json:"level"`
	Expires   string `json:"expires"`
	SetBy     string `json:"set_by"`
	Removable bool   `json:"removable"`
	Created   string `json:"created"`
}

// portalAllowlist is the answer of listAllowlist.
type portalAllowlist struct {
	Items []PortalAllowlistEntry `json:"items"`
	Max   int                    `json:"max"`
}

type allowlistEndpoints struct {
	websiteEntries allowlist.WebsiteEntries
}

func Endpoints(websiteEntries allowlist.WebsiteEntries) []integrationapi.Endpoint {
	e := &allowlistEndpoints{websiteEntries: websiteEntries}
	return []integrationapi.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Capability: contract.CapAllowlistWrite, Handler: e.list},
		{Method: "POST", Path: "/allowlist", Operation: "createAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.add", Handler: e.add},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "removeAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.remove", Handler: e.remove},
	}
}

func (e *allowlistEndpoints) list(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	list := portalAllowlist{Items: []PortalAllowlistEntry{}, Max: contract.MaxAllowlistPerWebsite}
	for _, entry := range e.websiteEntries.EntriesOfWebsite(r.Context(), c.Website) {
		list.Items = append(list.Items, entryOf(entry))
	}
	integrationapi.WriteJSON(w, list)
}

func (e *allowlistEndpoints) add(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	var req struct {
		IP      string `json:"ip"`
		CIDR    string `json:"cidr"`
		Host    string `json:"host"`
		Label   string `json:"label"`
		Expires string `json:"expires"`
	}
	if !integrationapi.ReadBody(w, r, &req) {
		return
	}
	entry, refusal := e.websiteEntries.CheckWebsiteEntry(allowlist.WebsiteAllowlistEntry{Website: c.Website, IP: req.IP, CIDR: req.CIDR, Host: req.Host, Label: req.Label, Expires: req.Expires,
		TokenID: c.KeyID, TokenLabel: c.KeyLabel, Actor: c.Actor}, time.Now())
	if refusal != "" {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", refusal)
		return
	}
	if !c.CountChange() {
		return
	}
	added, err := e.websiteEntries.AddToWebsite(r.Context(), entry)
	if errors.Is(err, allowlist.ErrWebsiteAllowlistFull) {
		integrationapi.Problem(w, http.StatusConflict, contract.CodeAllowlistCap, "This website already holds the maximum of 50 own IPs.")
		return
	}
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store own IP entry.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	integrationapi.WriteJSON(w, entryOf(added))
}

func (e *allowlistEndpoints) remove(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
		return
	}
	if !c.CountChange() {
		return
	}
	found, own, err := e.websiteEntries.RemoveFromWebsite(r.Context(), c.Website, id)
	switch {
	case err != nil:
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not remove own IP entry.")
	case !found:
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
	case !own:
		integrationapi.Problem(w, http.StatusConflict, contract.CodeNotOwn, "Only own IP entries set through this API can be removed here.")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func entryOf(e allowlist.WebsiteAllowlistEntry) PortalAllowlistEntry {
	view := PortalAllowlistEntry{
		ID:      e.ID,
		IP:      e.IP,
		CIDR:    e.CIDR,
		Host:    contractapi.Sanitize(e.Host, 253),
		Label:   contractapi.Sanitize(e.Label, contract.MaxAllowlistLabel),
		Level:   allowlist.AllowNoBlock,
		Expires: e.Expires,
		SetBy:   "operator",
		Created: e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if e.SetBy == contractapi.SetByIntegration {
		view.SetBy, view.Removable = "portal", true
	}
	return view
}
