package impl

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// keyWebsite is one website of a portal key.
type keyWebsite struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Capabilities []string `json:"capabilities"`
}

// keyWebsites is the answer of listWebsites.
type keyWebsites struct {
	Websites []keyWebsite `json:"websites"`
	// Truncated: the key holds more websites than one answer lists.
	Truncated bool `json:"truncated"`
}

// websiteAnswer is the answer of getWebsite. It names no node, no server and no
// hint of the server.
type websiteAnswer struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Hosts []string `json:"hosts"`
	// HostsTotal counts every host; Hosts lists at most 100.
	HostsTotal int    `json:"hosts_total"`
	Protection string `json:"protection"`
	// Status is ok, attention, disrupted or unknown, as the dashboard of
	// the operator shows it for this website. The reasons stay with the
	// operator: they name servers.
	Status      string `json:"status"`
	DataFrom    string `json:"data_from,omitempty"`
	GeneratedAt string `json:"generated_at"`
}

func (s *IntegrationAPIService) listWebsites(w http.ResponseWriter, r *http.Request) {
	caller := callerOf(r)
	out := keyWebsites{Websites: []keyWebsite{}}
	for _, ws := range s.sites.View().Websites() {
		if !caller.key.Covers(ws.ID) {
			continue
		}
		if len(out.Websites) == 1000 {
			out.Truncated = true
			break
		}
		out.Websites = append(out.Websites, keyWebsite{ID: ws.ID, Label: sanitize(ws.Label, 253), Capabilities: slices.Clone(caller.key.Rights(ws.ID))})
	}
	writeJSON(w, out)
}

func (s *IntegrationAPIService) getWebsite(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	now := s.now()
	pages, ok, _ := modules.Find[dashboard.Pages](s.core.Services()) // two are refused with their config
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "This gateway has no report on websites: it is built without the dashboard.")
		return
	}
	// Only its label, hosts, protection and status leave this API.
	d, ok := pages.WebsiteDetail(r.Context(), session.Website, now)
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "The website of this session is gone.")
		return
	}
	out := websiteAnswer{ID: d.Website.ID, Label: sanitize(d.Website.Label, 253), Hosts: []string{}, HostsTotal: d.Website.HostsTotal, Protection: d.Website.Protection,
		Status: d.Website.Status, GeneratedAt: formatTime(now)}
	for _, h := range d.Website.Hosts {
		out.Hosts = append(out.Hosts, sanitize(h, contractapi.MaxHost))
	}
	if t := s.dataFrom(r.Context(), session.Website); !t.IsZero() {
		out.DataFrom = formatTime(t)
	}
	writeJSON(w, out)
}

// dataFromKey is the store row with the time from which a website's data is
// answered, per website id: a host that moved to another customer does not
// show the events of the one before. Set on the host (`schild portal
// data-from`).
const dataFromKey = "integration_data_from_v1"

// dataFrom returns the earliest time this API answers for a website; the
// zero time for no bound.
func (s *IntegrationAPIService) dataFrom(ctx context.Context, website string) time.Time {
	raw, err := s.store.Get(ctx, dataFromKey)
	if err != nil {
		return time.Time{}
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return time.Time{}
	}
	t, _ := time.Parse("2006-01-02T15:04:05Z", m[website])
	return t
}
