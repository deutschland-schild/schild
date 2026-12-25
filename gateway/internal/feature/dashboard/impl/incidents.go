package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// incident is the answer of getIncident and unblockIncident: a block with its number.
type incident struct {
	Incident       decisions.Incident `json:"incident"`
	Status         string             `json:"status"`
	Time           string             `json:"time"`
	Request        eventSummary       `json:"request"`
	Reason         string             `json:"reason,omitempty"`
	UnblockedAt    *string            `json:"unblocked_at"`
	AllowlistEntry *string            `json:"allowlist_entry"`
	// v0.5 (FEAT-04): the website of the blocked request and the websites the
	// client touched; the block itself is gateway-wide.
	Site          string                  `json:"site,omitempty"`
	SitesAffected *websites.SitesAffected `json:"sites_affected,omitempty"`
	// Count, FirstSeen and LastSeen (v0.5, ADR-0011): the blocked requests of an
	// aggregated incident (per client, rule key and UTC minute); Request is
	// the first of them.
	Count     int64  `json:"count,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	// Block (FEAT-04 amendment 2026-10-29) is the timed block behind a
	// behaviour incident: how long and why. nil for a single request the
	// WAF blocked.
	Block *behaviourBlock `json:"block,omitempty"`
}

// incidentExport is the download of one incident (FEAT-12, FEAT-11).
type incidentExport struct {
	Incident   incident          `json:"incident"`
	ExportedAt string            `json:"exported_at"`
	Events     []json.RawMessage `json:"events"`
	Truncated  bool              `json:"truncated"`
	Context    *cr.Context       `json:"context,omitempty"`
}

// incidentPage is the answer of listIncidents.
type incidentPage struct {
	Items      []incident `json:"items"`
	NextCursor *string    `json:"next_cursor"`
}

func (s *DashboardService) incidentView(ctx context.Context, in *stored_events.Incident) incident {
	v := incident{Incident: in.Incident, Status: in.Status, Time: timeText(in.Time), Reason: in.Reason,
		UnblockedAt: timeTextOrNil(in.UnblockedAt), AllowlistEntry: textOrNil(in.AllowlistEntry), Site: in.Site}
	v.SitesAffected = s.SitesAffected(ctx, in.IP, in.Site, in.Time)
	v.Count, v.FirstSeen, v.LastSeen = incidentAggregate(in)
	if e, err := stored_events.GetEvent(ctx, s.store, in.EventID); err == nil {
		v.Request = eventSummaryOf(e)
		v.Block = incidentBlock(e, in.Incident)
		if v.Block != nil {
			v.Request.fillFromBehaviour(e, in.IP)
			s.blockEnd(v.Block, in)
		}
	} else {
		v.Request = eventSummary{ID: in.EventID, Time: timeText(in.Time), Type: events.RequestBlocked, Outcome: decide.Blocked, IP: in.IP, Incident: in.Incident}
	}
	return v
}

// incidentAggregate is count, first_seen and last_seen of an incident
// (ADR-0011); a row without them is one request at its time.
func incidentAggregate(in *stored_events.Incident) (int64, string, string) {
	n, first, last := in.Count, in.FirstSeen, in.LastSeen
	if n < 1 {
		n = 1
	}
	if first.IsZero() {
		first = in.Time
	}
	if last.IsZero() {
		last = in.Time
	}
	return n, timeText(first), timeText(last)
}

// fillFromBehaviour fills the request of a behaviour incident from the
// event (FEAT-04 measurement D.4: the incident page had no address, host or
// origin for a behaviour block): the client address of the incident, the
// host and route the scenario counted, the client's origin.
func (r *eventSummary) fillFromBehaviour(e *stored_events.EventRow, ip string) {
	var body struct {
		Data events.BehaviourTriggeredData `json:"data"`
	}
	if json.Unmarshal(e.Body, &body) != nil {
		return
	}
	d := body.Data
	r.IP, r.Incident, r.Host, r.Path = ip, e.Incident, d.Host, d.Route
	if r.IP == "" && d.Client != nil {
		r.IP = d.Client.IP
	}
	if d.Client != nil && d.Client.Geo.Country != "" {
		g := d.Client.Geo
		r.Geo = &eventGeo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
	}
}

// blockEnd sets the real end of a block that ended before its planned end
// (unblocked by the operator, it ended at unblocked_at; a block that does
// not run any more (a 15 min block is
// not kept over a restart) ended at the start of this process at the
// latest. A block that still runs keeps its end. The earliest of these
// wins: unblocking a block that already ended with a restart does not move
// its end to the click.
func (s *DashboardService) blockEnd(b *behaviourBlock, in *stored_events.Incident) {
	until, err := time.Parse(time.RFC3339, b.Until)
	if err != nil {
		return
	}
	now := s.now()
	blocks := s.blocks
	running, known := false, blocks != nil
	if known && until.After(now) {
		if ip, err := netip.ParseAddr(in.IP); err == nil {
			if bi, ok := blocks.RunningFor(ip); ok && bi.Incident == in.Incident {
				running = true
			}
		}
	}
	var unblocked time.Time
	if in.Status == "unblocked" {
		unblocked = in.UnblockedAt
	}
	end := blockEndAt(until, now, s.startedAt, in.Time, known, running, unblocked)
	if end.Before(until) {
		b.Until = timeText(end)
	}
	if blockEnded(end, now) {
		b.EndedAt = timeText(end)
	}
}

// blockEnded reports whether a block whose real end is end (blockEndAt)
// is no longer in force at now (behaviourBlock.EndedAt, contracts v0.5).
func blockEnded(end, now time.Time) bool { return !end.After(now) }

// blockEndAt is the real end of a timed block planned to end at until,
// started at incident: unblocked (non-zero) ends it then; a block the
// engine does not run any more (known: the engine was asked) ended at the
// start of this process when it began before it, else now; the earliest
// end wins.
func blockEndAt(until, now, started, incident time.Time, known, running bool, unblocked time.Time) time.Time {
	end := until
	if until.After(now) && known && !running {
		end = now
		if !started.IsZero() && incident.Before(started) {
			end = started
		}
	}
	if !unblocked.IsZero() && unblocked.Before(end) {
		end = unblocked
	}
	return end
}

// incidentBlock returns the timed block a behaviour event started (the
// event keeps scenario, ladder step, net class, duration and end, so the
// block is known after it ended or after a restart too). nil for every
// other event.
func incidentBlock(e *stored_events.EventRow, incident decisions.Incident) *behaviourBlock {
	if e.Type == events.BlockSet {
		return agentBlock(e, incident)
	}
	if e.Type != events.BehaviourTriggered {
		return nil
	}
	var body struct {
		Data events.BehaviourTriggeredData `json:"data"`
	}
	if json.Unmarshal(e.Body, &body) != nil {
		return nil
	}
	d := body.Data
	if d.Action != "block" || d.Level < 1 || d.Until == "" || d.Scenario == "" {
		return nil
	}
	b := &behaviourBlock{Source: decisions.Behaviour(d.Scenario), Until: d.Until, Level: d.Level, Incident: incident,
		Persisted: d.DurationS > events.PersistOverS}
	if d.Client != nil {
		b.NetClass = d.Client.Geo.NetClass
	}
	if d.DurationS >= 1 {
		b.DurationS = min(d.DurationS, events.MaxBlockHostingS)
	}
	return b
}

// agentBlock returns the block an agent set (FEAT-13), or the operator by hand
// (FEAT-10, source dashboard, no token), from its event.
func agentBlock(e *stored_events.EventRow, incident decisions.Incident) *behaviourBlock {
	var body struct {
		Data events.AgentBlockSet `json:"data"`
	}
	if json.Unmarshal(e.Body, &body) != nil {
		return nil
	}
	d := body.Data
	if d.Effect != rules.EffectBlock || d.Until == "" {
		return nil
	}
	if d.Actor == author.Dashboard {
		return &behaviourBlock{Source: decisions.Dashboard, Until: d.Until, Level: 1, Incident: incident, NetClass: d.Client.Geo.NetClass, DurationS: d.DurationS,
			Persisted: d.Persisted}
	}
	return &behaviourBlock{Source: decisions.Agent(d.TokenID), Until: d.Until, Level: 1, Incident: incident, NetClass: d.Client.Geo.NetClass, DurationS: d.DurationS,
		Persisted: d.Persisted, SetBy: &blockSetBy{TokenID: d.TokenID, TokenLabel: d.TokenLabel}, AgentReason: d.Reason}
}

// blockBehindIncident is the timed block behind an incident with its end (nil:
// none), for the agent API.
func (s *DashboardService) blockBehindIncident(ctx context.Context, in *stored_events.Incident) *behaviourBlock {
	e, err := stored_events.GetEvent(ctx, s.store, in.EventID)
	if err != nil {
		return nil
	}
	b := incidentBlock(e, in.Incident)
	if b != nil {
		s.blockEnd(b, in)
	}
	return b
}

func (s *DashboardService) loadIncident(w http.ResponseWriter, r *http.Request) *stored_events.Incident {
	id, err := decisions.ParseIncident(strings.ToUpper(strings.TrimSpace(r.PathValue("incident"))))
	if err != nil {
		problem(w, 404, "not_found", "Diese Vorfallnummer gibt es nicht. Sie hat die Form K7QM-4XWD.", nil)
		return nil
	}
	in, err := stored_events.GetIncident(r.Context(), s.store, id)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, 404, "not_found", "Zu dieser Vorfallnummer ist nichts gespeichert. Prüf die Schreibweise; alte Vorfälle werden nach der eingestellten Frist gelöscht.", nil)
		return nil
	}
	if err != nil {
		s.internal(w, err)
		return nil
	}
	return in
}

func (s *DashboardService) getIncident(w http.ResponseWriter, r *http.Request) {
	if in := s.loadIncident(w, r); in != nil {
		writeJSON(w, 200, s.incidentView(r.Context(), in))
	}
}

// incidentExportEvents bounds the events in a download (FEAT-12, FEAT-11).
const incidentExportEvents = 1000

// exportIncident answers the download of one incident (FEAT-12, FEAT-11). The file leaves
// retention and privacy/delete, so every download is recorded.
func (s *DashboardService) exportIncident(w http.ResponseWriter, r *http.Request) {
	in := s.loadIncident(w, r)
	if in == nil {
		return
	}
	ctx := r.Context()
	rows, err := stored_events.EventsByIncident(ctx, s.store, in.Incident, incidentExportEvents+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := incidentExport{Incident: s.incidentView(ctx, in), ExportedAt: timeText(s.now()), Events: []json.RawMessage{}}
	if len(rows) > incidentExportEvents {
		rows, out.Truncated = rows[:incidentExportEvents], true
	}
	for _, e := range rows {
		out.Events = append(out.Events, json.RawMessage(e.Body))
	}
	if s.requestRing != nil {
		c, _, err := s.requestContext(ctx, in.EventID)
		switch {
		case err == nil:
			out.Context = &c
		case s.log != nil: // a busy ring or a lost event: the file still helps
			ratelog.Warn(s.log, "incident export without context", "err", err)
		}
	}
	// The file leaves the gateway: its entry is written before the answer,
	// and without the entry there is no file.
	en := s.newAuditEntry(r, "incident.export", "exportIncident")
	en.Subject, en.Website = in.Incident.String(), auditWebsite(in.Site)
	if err := s.audit.Write(ctx, en); err != nil {
		s.internal(w, err)
		return
	}
	if s.events != nil {
		data := events.IncidentExportedData{Incident: in.Incident, By: sessionOf(r).User, Events: len(out.Events)}
		s.events.Emit(events.IncidentExported, s.now(), data, event_log.Index{Incident: in.Incident, Summary: "incident exported " + in.Incident.String()})
	}
	w.Header().Set("Content-Disposition", `attachment; filename="schild-incident-`+in.Incident.String()+`.json"`)
	writeJSON(w, 200, out)
}

func (s *DashboardService) listIncidents(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	status := q.enum("status", "blocked", "unblocked")
	site := s.siteParam(q)
	limit := q.limit()
	now := s.now()
	if to.IsZero() {
		to = now.Add(time.Second)
	}
	if from.IsZero() {
		from = to.Add(-7 * 24 * time.Hour)
	}
	if !from.Before(to) || to.Sub(from) > 31*24*time.Hour {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "höchstens 31 Tage, from vor to"})
	}
	var bms int64
	var bid decisions.Incident
	if c := r.URL.Query().Get("cursor"); c != "" {
		ms, id, ok := strings.Cut(strings.TrimPrefix(c, "i"), "_")
		n, err := strconv.ParseInt(ms, 10, 64)
		incident, notOne := decisions.ParseIncident(id)
		if !ok || err != nil || !strings.HasPrefix(c, "i") || notOne != nil {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		bms, bid = n, incident
	}
	if q.failed(w) {
		return
	}
	rows, err := stored_events.IncidentsInRange(r.Context(), s.store, from, to, stored_events.IncidentFilter{Site: site, Status: status}, bms, bid, limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := incidentPage{Items: []incident{}}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		c := "i" + strconv.FormatInt(last.Time.UnixMilli(), 10) + "_" + last.Incident.String()
		page.NextCursor = &c
	}
	for _, in := range rows {
		page.Items = append(page.Items, s.incidentView(r.Context(), in))
	}
	writeJSON(w, 200, page)
}
