package impl

import (
	"cmp"
	"errors"
	"net/http"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// PortalAllowlistEntry is an own IP of a website as the integration API shows it.
type PortalAllowlistEntry struct {
	ID        string       `json:"id"`
	IP        string       `json:"ip,omitempty"`
	CIDR      string       `json:"cidr,omitempty"`
	Host      string       `json:"host,omitempty"`
	Label     string       `json:"label"`
	Level     allow.Level  `json:"level"`
	Expires   allow.Expiry `json:"expires"`
	SetBy     string       `json:"set_by"`
	Removable bool         `json:"removable"`
	Created   string       `json:"created"`
}

// portalAllowlist is the answer of listAllowlist.
type portalAllowlist struct {
	Items []PortalAllowlistEntry `json:"items"`
	Max   int                    `json:"max"`
}

func (s *AllowlistService) IntegrationEndpoints() []integrationapi.Endpoint {
	return []integrationapi.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Capability: contract.CapAllowlistWrite, Handler: s.listForPortal},
		{Method: "POST", Path: "/allowlist", Operation: "createAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.add", Handler: s.addForPortal},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "removeAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.remove", Handler: s.removeForPortal},
	}
}

func (s *AllowlistService) listForPortal(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	list := portalAllowlist{Items: []PortalAllowlistEntry{}, Max: contract.MaxAllowlistPerWebsite}
	for _, entry := range s.EntriesOfWebsite(r.Context(), c.Website) {
		list.Items = append(list.Items, portalEntryOf(entry))
	}
	integrationapi.WriteJSON(w, list)
}

func (s *AllowlistService) addForPortal(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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
	expires, err := allow.ParseExpiry(cmp.Or(strings.TrimSpace(req.Expires), "never"))
	entry, refusal := s.CheckWebsiteEntry(allowlist.WebsiteAllowlistEntry{Website: c.Website, IP: req.IP, CIDR: req.CIDR, Host: req.Host, Label: req.Label, Expires: expires,
		TokenID: c.KeyID, TokenLabel: c.KeyLabel, Actor: c.Actor}, time.Now())
	if refusal == "" && err != nil {
		refusal = expiryRefused
	}
	if refusal != "" {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", refusal)
		return
	}
	if !c.CountChange() {
		return
	}
	added, err := s.AddToWebsite(r.Context(), entry)
	if errors.Is(err, allowlist.ErrWebsiteAllowlistFull) {
		integrationapi.Problem(w, http.StatusConflict, contract.CodeAllowlistCap, "This website already holds the maximum of 50 own IPs.")
		return
	}
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store own IP entry.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	integrationapi.WriteJSON(w, portalEntryOf(added))
}

func (s *AllowlistService) removeForPortal(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
		return
	}
	if !c.CountChange() {
		return
	}
	removal, err := s.RemoveFromWebsite(r.Context(), c.Website, id)
	switch {
	case err != nil:
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not remove own IP entry.")
	case removal == contract.NotFound:
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
	case removal == contract.NotOwn:
		integrationapi.Problem(w, http.StatusConflict, contract.CodeNotOwn, "Only own IP entries set through this API can be removed here.")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func portalEntryOf(e allowlist.WebsiteAllowlistEntry) PortalAllowlistEntry {
	view := PortalAllowlistEntry{
		ID:      e.ID,
		IP:      e.IP,
		CIDR:    e.CIDR,
		Host:    contractapi.Sanitize(e.Host, 253),
		Label:   contractapi.Sanitize(e.Label, contract.MaxAllowlistLabel),
		Level:   allow.NoBlock,
		Expires: e.Expires,
		SetBy:   "operator",
		Created: e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if e.SetBy == author.Integration {
		view.SetBy, view.Removable = "portal", true
	}
	return view
}
