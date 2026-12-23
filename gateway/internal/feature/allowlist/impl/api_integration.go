package impl

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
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

var websiteHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (s *AllowlistService) IntegrationEndpoints() []integrationapi.Endpoint {
	return []integrationapi.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Capability: contract.CapAllowlistWrite, Handler: s.portalList},
		{Method: "POST", Path: "/allowlist", Operation: "createAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.add", Handler: s.portalAdd},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "removeAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.remove", Handler: s.portalRemove},
	}
}

func (s *AllowlistService) portalList(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	list := portalAllowlist{Items: []PortalAllowlistEntry{}, Max: contract.MaxAllowlistPerWebsite}
	for _, e := range s.entriesOfWebsite(r.Context(), c.Website) {
		list.Items = append(list.Items, portalEntry(e))
	}
	integrationapi.WriteJSON(w, list)
}

func (s *AllowlistService) portalAdd(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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
	req.IP = strings.TrimSpace(req.IP)
	req.CIDR = strings.TrimSpace(req.CIDR)
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	req.Label = strings.TrimSpace(req.Label)
	req.Expires = strings.TrimSpace(req.Expires)

	given := 0
	for _, v := range []string{req.IP, req.CIDR, req.Host} {
		if v != "" {
			given++
		}
	}
	if given != 1 {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Give exactly one of ip, cidr or host.")
		return
	}
	if req.Host != "" {
		if len(req.Host) > 253 || !websiteHostPattern.MatchString(req.Host) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", "host must be a valid DNS hostname.")
			return
		}
	} else {
		prefix, err := integrationapi.ParseWebsitePrefix(req.IP, req.CIDR)
		if err != nil {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		if req.IP != "" {
			req.IP = prefix.Addr().String()
		} else {
			req.CIDR = prefix.String()
		}
	}
	if req.Label == "" || len(req.Label) > contract.MaxAllowlistLabel || contractapi.Sanitize(req.Label, contract.MaxAllowlistLabel) != req.Label {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "label must be 1 to 100 bytes without control characters.")
		return
	}
	if req.Expires != "" && req.Expires != "never" {
		expires, err := time.Parse(time.RFC3339, req.Expires)
		if err != nil || !expires.After(time.Now()) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", "expires must be 'never' or an RFC 3339 timestamp in the future.")
			return
		}
		req.Expires = expires.UTC().Format(time.RFC3339)
	} else {
		req.Expires = "never"
	}
	if !c.CountChange() {
		return
	}
	e, err := s.AddToWebsite(r.Context(), WebsiteAllowlistEntry{Website: c.Website, IP: req.IP, CIDR: req.CIDR, Host: req.Host, Label: req.Label, Expires: req.Expires,
		TokenID: c.KeyID, TokenLabel: c.KeyLabel, Actor: c.Actor})
	if errors.Is(err, errWebsiteAllowlistFull) {
		integrationapi.Problem(w, http.StatusConflict, contract.CodeAllowlistCap, "This website already holds the maximum of 50 own IPs.")
		return
	}
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store own IP entry.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	integrationapi.WriteJSON(w, portalEntry(e))
}

func (s *AllowlistService) portalRemove(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
		return
	}
	if !c.CountChange() {
		return
	}
	found, own, err := s.RemoveFromWebsite(r.Context(), c.Website, id)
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

func portalEntry(e WebsiteAllowlistEntry) PortalAllowlistEntry {
	view := PortalAllowlistEntry{
		ID:      e.ID,
		IP:      e.IP,
		CIDR:    e.CIDR,
		Host:    contractapi.Sanitize(e.Host, 253),
		Label:   contractapi.Sanitize(e.Label, contract.MaxAllowlistLabel),
		Level:   allowlist.AllowNoBlock,
		Expires: e.Expires,
		SetBy:   "operator",
		Created: formatTime(e.CreatedAt),
	}
	if e.SetBy == contractapi.SetByIntegration {
		view.SetBy, view.Removable = "portal", true
	}
	return view
}

var _ integrationapi.ProvidesIntegrationEndpoints = (*AllowlistService)(nil)
