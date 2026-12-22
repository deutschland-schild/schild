package allowlist

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// IntegrationRoutes are the operations of the own IPs of a website in the
// integration API.
func (s *Service) IntegrationRoutes() []integrationapi.Route {
	return []integrationapi.Route{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Capability: contract.CapAllowlistWrite, Handler: s.portalList},
		{Method: "POST", Path: "/allowlist", Operation: "createAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.add", Handler: s.portalAdd},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "removeAllowlistEntry", Capability: contract.CapAllowlistWrite, Change: "allowlist.remove", Handler: s.portalRemove},
	}
}

// PortalEntry is one own IP of a website in the integration API.
type PortalEntry struct {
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

// PortalList is the answer of listAllowlist.
type PortalList struct {
	Items []PortalEntry `json:"items"`
	Max   int           `json:"max"`
}

var dyndnsHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func portalView(e WebsiteEntry) PortalEntry {
	out := PortalEntry{
		ID:      e.ID,
		IP:      e.IP,
		CIDR:    e.CIDR,
		Host:    contractapi.Sanitize(e.Host, 253),
		Label:   contractapi.Sanitize(e.Label, contract.MaxAllowlistLabel),
		Level:   modules.AllowNoBlock,
		Expires: e.Expires,
		SetBy:   "operator",
		Created: ts(e.CreatedAt),
	}
	if e.SetBy == contractapi.SetByIntegration {
		out.SetBy, out.Removable = "portal", true
	}
	return out
}

func (s *Service) portalList(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	out := PortalList{Items: []PortalEntry{}, Max: contract.MaxAllowlistPerWebsite}
	for _, e := range s.Website(r.Context(), c.Website) {
		out.Items = append(out.Items, portalView(e))
	}
	integrationapi.WriteJSON(w, out)
}

func (s *Service) portalAdd(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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

	nTargets := 0
	for _, v := range []string{req.IP, req.CIDR, req.Host} {
		if v != "" {
			nTargets++
		}
	}
	if nTargets != 1 {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "Give exactly one of ip, cidr or host.")
		return
	}
	if req.Host != "" {
		if len(req.Host) > 253 || !dyndnsHostRe.MatchString(req.Host) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", "host must be a valid DNS hostname.")
			return
		}
	} else {
		p, err := integrationapi.ParseWebsitePrefix(req.IP, req.CIDR)
		if err != nil {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		if req.IP != "" {
			req.IP = p.Addr().String()
		} else {
			req.CIDR = p.String()
		}
	}
	if req.Label == "" || len(req.Label) > contract.MaxAllowlistLabel || contractapi.Sanitize(req.Label, contract.MaxAllowlistLabel) != req.Label {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "label must be 1 to 100 bytes without control characters.")
		return
	}
	if req.Expires != "" && req.Expires != "never" {
		t, err := time.Parse(time.RFC3339, req.Expires)
		if err != nil || !t.After(time.Now()) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", "expires must be 'never' or an RFC 3339 timestamp in the future.")
			return
		}
		req.Expires = t.UTC().Format(time.RFC3339)
	} else {
		req.Expires = "never"
	}
	if !c.CountChange() {
		return
	}
	e, err := s.AddToWebsite(r.Context(), WebsiteEntry{Website: c.Website, IP: req.IP, CIDR: req.CIDR, Host: req.Host, Label: req.Label, Expires: req.Expires,
		TokenID: c.KeyID, TokenLabel: c.KeyLabel, Actor: c.Actor})
	if errors.Is(err, ErrWebsiteFull) {
		integrationapi.Problem(w, http.StatusConflict, contract.CodeAllowlistCap, "This website already holds the maximum of 50 own IPs.")
		return
	}
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store own IP entry.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	integrationapi.WriteJSON(w, portalView(e))
}

func (s *Service) portalRemove(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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

var _ integrationapi.HasRoutes = (*Service)(nil)
