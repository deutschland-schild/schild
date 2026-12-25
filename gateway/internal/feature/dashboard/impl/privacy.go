package impl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// privacySummary is the answer of privacySearch: what is stored about one address.
type privacySummary struct {
	IP               string               `json:"ip"`
	Events           int                  `json:"events"`
	Sessions         int                  `json:"sessions"`
	Incidents        []decisions.Incident `json:"incidents"`
	FirstSeen        *string              `json:"first_seen"`
	LastSeen         *string              `json:"last_seen"`
	IPTruncatedAfter *string              `json:"ip_truncated_after"`
	Allowlisted      bool                 `json:"allowlisted"`
}

// privacyRequest is the body of privacyExport.
type privacyRequest struct {
	IP string `json:"ip"`
}

// privacyExport is the answer of privacyExport.
type privacyExport struct {
	IP         string            `json:"ip"`
	ExportedAt string            `json:"exported_at"`
	Events     []json.RawMessage `json:"events"`
	Requests   []cr.Record       `json:"requests,omitempty"`
	// Audit are the audit entries that name the address (FEAT-16): they
	// stay in the log until audit_log.keep_days.
	Audit []map[string]any `json:"audit,omitempty"`
	// AuditTruncated: more than the 500 newest entries name the address.
	AuditTruncated bool `json:"audit_truncated,omitempty"`
}

// privacyDeleteRequest is the body of privacyDelete.
type privacyDeleteRequest struct {
	IP            string `json:"ip"`
	Confirm       bool   `json:"confirm"` // set by the UI after its dialog, no password
	KeepIncidents bool   `json:"keep_incidents"`
}

// privacyDeleteResult is the answer of privacyDelete.
type privacyDeleteResult struct {
	IP                      string `json:"ip"`
	DeletedEvents           int    `json:"deleted_events"`
	DeletedSessions         int    `json:"deleted_sessions"`
	DeletedAllowlistEntries int    `json:"deleted_allowlist_entries"`
	ErasedRequests          int    `json:"erased_requests,omitempty"`
	// Nodes: in a group, how far the erasure got.
	Nodes *cluster.ErasureNodes `json:"nodes,omitempty"`
}

func parseIP(w http.ResponseWriter, v, pointer string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || len(v) > 64 {
		invalid(w, "Das ist keine gültige IP-Adresse.", dashboard.FieldError{Pointer: pointer, Detail: "IPv4- oder IPv6-Adresse"})
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func (s *DashboardService) privacySearch(w http.ResponseWriter, r *http.Request) {
	ip, ok := parseIP(w, r.URL.Query().Get("ip"), "#/query/ip")
	if !ok {
		return
	}
	sum, err := stored_events.SummarizeIP(r.Context(), s.store, ip.String())
	if err != nil {
		s.internal(w, err)
		return
	}
	out := privacySummary{IP: ip.String(), Events: sum.Events, Sessions: sum.Sessions, Incidents: sum.Incidents,
		FirstSeen: timeTextOrNil(sum.FirstSeen), LastSeen: timeTextOrNil(sum.LastSeen), Allowlisted: s.allowlisted(ip)}
	if !sum.Untruncated.IsZero() {
		days := s.storage.Retention().RawIPDays
		out.IPTruncatedAfter = timeTextOrNil(sum.Untruncated.Add(time.Duration(days) * 24 * time.Hour))
	}
	writeJSON(w, 200, out)
}

func (s *DashboardService) privacyExport(w http.ResponseWriter, r *http.Request) {
	var req privacyRequest
	if !decode(w, r, &req) {
		return
	}
	ip, ok := parseIP(w, req.IP, "/ip")
	if !ok {
		return
	}
	rows, err := stored_events.EventsByIP(r.Context(), s.store, ip.String(), 100000)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := privacyExport{IP: ip.String(), ExportedAt: timeText(s.now()), Events: []json.RawMessage{}}
	for _, e := range rows {
		out.Events = append(out.Events, json.RawMessage(e.Body))
	}
	if s.requestRing != nil {
		if out.Requests, err = s.requestRing.ByIP(r.Context(), ip, 10000, s.now()); err != nil {
			s.internal(w, err)
			return
		}
	}
	// The audit entries that name the address belong to what is stored
	// about it (contracts/audit.md section 7).
	if out.Audit, err = s.audit.Naming(r.Context(), ip.String(), audit_log.MaxPage+1); err != nil {
		s.internal(w, err)
		return
	}
	if len(out.Audit) > audit_log.MaxPage {
		out.Audit, out.AuditTruncated = out.Audit[:audit_log.MaxPage], true
	}
	// That it happened and how much, not the content and not the address.
	en := s.newAuditEntry(r, "privacy.export", "privacyExport")
	en.After = map[string]any{"events": len(out.Events), "requests": len(out.Requests)}
	if err := s.audit.Write(r.Context(), en); err != nil {
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="schild-export-`+strings.NewReplacer(":", "-", ".", "-").Replace(ip.String())+`.json"`)
	writeJSON(w, 200, out)
}

func (s *DashboardService) privacyDelete(w http.ResponseWriter, r *http.Request) {
	var req privacyDeleteRequest
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		invalid(w, "Bestätige das Löschen.", dashboard.FieldError{Pointer: "/confirm", Detail: "muss true sein"})
		return
	}
	ip, ok := parseIP(w, req.IP, "/ip")
	if !ok {
		return
	}
	// Art. 17 also lifts a running block, kept ones included (FEAT-05
	// amendment). The blocks a group holds of this client end with the
	// erasure: their lifts are noted in the transaction that erases, and no
	// block of the group starts between that and the end of the block here.
	//
	// The request ring is erased first: it is a store of its own, and the
	// entry of the erasure, written with the erasure of schild.db, names
	// how much went there too. The entry holds numbers and no address
	// (privacy.erase); the audit entries that name the address stay as
	// they are until audit_log.keep_days (contracts/audit.md section 7).
	var err error
	erased := 0
	if s.requestRing != nil {
		if erased, err = s.requestRing.ForgetIP(r.Context(), ip); err != nil {
			s.internal(w, err)
			return
		}
	}
	incidents := 0
	if sum, err := stored_events.SummarizeIP(r.Context(), s.store, ip.String()); err == nil {
		incidents = len(sum.Incidents)
	}
	// A single gateway names no lifts, and still ends the block that runs.
	running := 0
	blocks := s.blocks
	if blocks != nil {
		if _, ok := blocks.RunningFor(ip); ok {
			running = 1
		}
	}
	var res *stored_events.DeleteResult
	erase := func(lifts []decisions.Incident) error {
		return s.audit.Tx(r.Context(), func(ctx context.Context, rec *audit_log.Rec) (err error) {
			if res, err = stored_events.DeleteIP(ctx, s.store, ip.String(), req.KeepIncidents, store.TruncateBody, lifts...); err != nil {
				return err
			}
			en := s.newAuditEntry(r, "privacy.erase", "privacyDelete")
			en.After = map[string]any{"events": res.Events, "incidents": incidents, "requests": erased, "blocks": max(len(lifts), running),
				"allowlist": res.Allowlist, "keep_incidents": req.KeepIncidents}
			rec.Add(en)
			return nil
		})
	}
	if blocks != nil {
		err = blocks.Erase(ip, erase)
	} else {
		err = erase(nil)
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := s.releasedClients.Reload(r.Context()); err != nil {
		s.log.Error("released clients not read after an address was erased, schild tries again", "err", err)
	}
	s.reloadAllow(r.Context())
	out := privacyDeleteResult{IP: ip.String(), DeletedEvents: res.Events, DeletedSessions: res.Sessions, DeletedAllowlistEntries: res.Allowlist, ErasedRequests: erased}
	if s.group != nil {
		out.Nodes = boundedNodes(s.group.Erased(r.Context(), ip, req.KeepIncidents))
	}
	writeJSON(w, 200, out)
}
