package impl

import (
	"context"
	"fmt"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

func (s *AgentAPIService) listIncidents(w http.ResponseWriter, r *http.Request) {
	from, to, ok := parseTimeRange(w, r, contractapi.IncidentWindow)
	if !ok {
		return
	}
	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	st := q.Get("status")
	if st != "" && st != "blocked" && st != "unblocked" {
		writeInvalidParameter(w, "status", "blocked or unblocked")
		return
	}
	site, ok := s.parseWebsite(w, r)
	if !ok {
		return
	}
	bms, after, err := parseCursor(q.Get("cursor"))
	if err != nil {
		writeInvalidParameter(w, "cursor", "bad cursor")
		return
	}
	bid := decisions.IncidentOfRecord(after)
	page := contractapi.IncidentPage{Items: []contractapi.Incident{}}
	scanned, more := 0, false
	for {
		chunk := min(500, contractapi.MaxScanRows-scanned)
		rows, err := stored_events.IncidentsInRange(r.Context(), s.store, from, to, stored_events.IncidentFilter{Site: site}, bms, bid, chunk)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", "")
			return
		}
		full := false
		for _, in := range rows {
			scanned++
			bms, bid = in.Time.UnixMilli(), in.Incident
			if st == "" || in.Status == st {
				page.Items = append(page.Items, s.incident(r.Context(), in))
				if full = len(page.Items) == limit; full {
					break
				}
			}
		}
		if full {
			more = true
			break
		}
		if len(rows) < chunk {
			break
		}
		if scanned >= contractapi.MaxScanRows {
			more, page.ScanCapped = true, true
			break
		}
	}
	if more {
		call := fmt.Sprintf("%d_%s", bms, bid)
		page.NextCursor = &call
	}
	if call, ok := r.Context().Value(agentCallKey{}).(*agentCall); ok {
		call.rows = scanned
	}
	writeJSON(w, page)
}

func (s *AgentAPIService) getIncident(w http.ResponseWriter, r *http.Request) {
	id, err := decisions.ParseIncident(r.PathValue("incident"))
	if err != nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such incident.")
		return
	}
	in, err := stored_events.GetIncident(r.Context(), s.store, id)
	if err != nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such incident.")
		return
	}
	writeJSON(w, s.incident(r.Context(), in))
}

func (s *AgentAPIService) incident(ctx context.Context, in *stored_events.Incident) contractapi.Incident {
	out := contractapi.Incident{Incident: in.Incident, Status: in.Status, Time: formatTime(in.Time), EventID: in.EventID, Sources: []decisions.Source{}}
	if out.Status != "unblocked" {
		out.Status = "blocked"
	}
	out.ClientPseudonym, out.ClientNet = s.pseudonymAndNetwork(in.IP)
	out.IP = address(in.IP)
	out.Reason = contractapi.Sanitize(in.Reason, contractapi.MaxReason)
	out.Sources = append(out.Sources, in.Sources[:min(len(in.Sources), 32)]...)
	if !in.UnblockedAt.IsZero() {
		u := formatTime(in.UnblockedAt)
		out.UnblockedAt = &u
	}
	out.Site = in.Site
	// ADR-0011: aggregated incidents (count of blocked requests, first and last).
	out.Count, out.FirstSeen, out.LastSeen = max(in.Count, 1), formatTime(in.Time), formatTime(in.Time)
	if !in.FirstSeen.IsZero() {
		out.FirstSeen = formatTime(in.FirstSeen)
	}
	if !in.LastSeen.IsZero() {
		out.LastSeen = formatTime(in.LastSeen)
	}
	if s.pages != nil {
		if sa := s.pages.SitesAffected(ctx, in.IP, in.Site, in.Time); sa != nil {
			out.SitesAffected = &contractapi.SitesAffected{Sites: sa.Sites, Count: sa.Count, Total: sa.Total}
		}
		if b := s.pages.AgentIncidentBlock(ctx, in); b != nil {
			b.AgentReason = contractapi.Sanitize(b.AgentReason, contractapi.MaxReason)
			out.Block = b
		}
	}
	return out
}
