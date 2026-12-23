package impl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check"
)

// Errors the dashboard maps to problem codes.
var (
	errCheckRunning        = errors.New("check_running")
	errCheckUnavailable    = errors.New("check_unavailable")
	errFingerprintMismatch = errors.New("fingerprint_mismatch")
	errAgentOfConfig       = errors.New("config_agent")
	errConflict            = errors.New("conflict")
	errAgentsDisabled      = errors.New("agents disabled")
)

func (m *HostInventory) summaryOf(ctx context.Context, id, hostname, role string, agentID *string, a *storedAgent) (HostSummary, error) {
	h := HostSummary{ID: id, Hostname: hostname, Role: role, AgentID: agentID}
	iv := m.agentInterval()
	if role == "gateway" {
		iv = 24 * time.Hour // the systemd timer of schild check
	}
	ivm := int(iv / time.Minute)
	h.IntervalMinutes = &ivm
	hist, err := m.reportHistory(ctx, id, 1)
	if err != nil {
		return h, err
	}
	var last time.Time
	if len(hist) > 0 {
		n := hist[0]
		last = n.Received
		h.LastReportAt, h.ReceivedAt = formatTimeOrNil(n.Started), formatTimeOrNil(n.Received)
		h.Counts, h.Unreadable = n.Counts, n.Unreadable
		if body, err := m.newestReport(ctx, id); err == nil && body != nil {
			// FEAT-16: accepted findings are not open. Without an acceptance
			// the counts stored with the report stand.
			if rows, err := m.storedAcceptances(ctx, id); err != nil {
				return h, err
			} else if len(rows) > 0 {
				var active map[findingKey]bool
				h.Counts, active = countWithoutAccepted(body, rows)
				h.Accepted = int64(len(active))
			}
			var r struct {
				Host struct {
					Hostname string `json:"hostname"`
					OS       struct {
						Name string  `json:"name"`
						EOL  *string `json:"eol"`
					} `json:"os"`
				} `json:"host"`
				Run struct {
					DurationMS int64 `json:"duration_ms"`
				} `json:"run"`
			}
			if json.Unmarshal(body, &r) == nil {
				h.OS = &HostOS{Name: r.Host.OS.Name, EOL: r.Host.OS.EOL}
				d := r.Run.DurationMS
				h.DurationMS = &d
				if role == "gateway" && r.Host.Hostname != "" {
					h.Hostname = r.Host.Hostname
				}
			}
		}
	}
	open := h.Counts.Critical + h.Counts.High + h.Counts.Medium + h.Counts.Low
	switch {
	case a != nil && a.Status == "revoked":
		h.Status = "revoked"
	case a != nil:
		// Silent: no accepted report within twice the interval (counted from
		// the confirmation while there is none yet).
		ref := last
		if ref.IsZero() {
			ref = a.Confirmed
		}
		h.Silent = !ref.IsZero() && m.now().Sub(ref) > 2*iv
		switch {
		case h.Silent:
			h.Status = "silent"
		case last.IsZero():
			h.Status = "waiting"
		case open > 0:
			h.Status = "findings"
		default:
			h.Status = "ok"
		}
	case last.IsZero():
		h.Status = "waiting"
	case open > 0:
		h.Status = "findings"
	default:
		h.Status = "ok"
	}
	return h, nil
}

func (m *HostInventory) localHostname() string {
	if n := m.site.NodeName; n != "" {
		return n
	}
	return localHostID
}

// allHosts returns this gateway first, then the other gateways of the group, then the
// agents, each by hostname. Pending agents are no hosts yet.
func (m *HostInventory) allHosts(ctx context.Context) ([]HostSummary, error) {
	m.importLocalReportsIfStale(ctx)
	local, err := m.summaryOf(ctx, localHostID, m.localHostname(), "gateway", nil, nil)
	if err != nil {
		return nil, err
	}
	out := []HostSummary{local}
	ps, err := m.storedPeers(ctx)
	if err != nil {
		return nil, err
	}
	var peerSummaries []HostSummary
	for _, p := range ps {
		s, err := m.summaryOf(ctx, p.NodeID, p.Hostname, "gateway", nil, nil)
		if err != nil {
			return nil, err
		}
		peerSummaries = append(peerSummaries, s)
	}
	sort.SliceStable(peerSummaries, func(i, j int) bool { return peerSummaries[i].Hostname < peerSummaries[j].Hostname })
	out = append(out, peerSummaries...)
	as, err := m.storedAgents(ctx)
	if err != nil {
		return nil, err
	}
	var rest []HostSummary
	for _, a := range as {
		if a.Status == "pending" {
			continue
		}
		id := a.ID
		s, err := m.summaryOf(ctx, a.ID, a.Hostname, "agent", &id, a)
		if err != nil {
			return nil, err
		}
		rest = append(rest, s)
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].Hostname < rest[j].Hostname })
	return append(out, rest...), nil
}

// pageOf cuts a list with an opaque offset cursor.
func pageOf[T any](items []T, cursor string, limit int) ([]T, *string, error) {
	off := 0
	if cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, nil, err
		}
		if off, err = strconv.Atoi(strings.TrimPrefix(string(b), "o:")); err != nil || off < 0 {
			return nil, nil, errors.New("bad cursor")
		}
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if off > len(items) {
		off = len(items)
	}
	end := min(off+limit, len(items))
	var next *string
	if end < len(items) {
		c := base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
		next = &c
	}
	page := items[off:end]
	if page == nil {
		page = []T{}
	}
	return page, next, nil
}

// Host returns one host with its newest report and history.
func (m *HostInventory) Host(ctx context.Context, id string) (*HostDetail, error) {
	hs, err := m.allHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hs {
		if h.ID != id {
			continue
		}
		d := &HostDetail{Host: h, History: []HostReportRef{}, Accepted: []AcceptedFinding{}}
		body, err := m.newestReport(ctx, id)
		if err != nil {
			return nil, err
		}
		if body != nil {
			d.Report = json.RawMessage(body)
		}
		hist, err := m.reportHistory(ctx, id, 365)
		if err != nil {
			return nil, err
		}
		for i, r := range hist {
			ref := HostReportRef{ReportID: r.ReportID, StartedAt: formatTime(r.Started), ReceivedAt: formatTime(r.Received), Counts: r.Counts}
			if i == 0 {
				ref.Counts = h.Counts // the newest report, as the host shows it (FEAT-16)
			}
			d.History = append(d.History, ref)
		}
		if d.Accepted, err = m.acceptedFindings(ctx, id, body); err != nil {
			return nil, err
		}
		if id != localHostID {
			if d.LastRejected, err = m.lastRejected(ctx, id); err != nil {
				return nil, err
			}
			if body != nil {
				d.Annotations = annotationsOf(body)
			}
		}
		return d, nil
	}
	return nil, errNotFound
}

func (m *HostInventory) hostExists(ctx context.Context, hostID string) error {
	hs, err := m.allHosts(ctx)
	if err != nil {
		return err
	}
	for _, h := range hs {
		if h.ID == hostID {
			return nil
		}
	}
	return errNotFound
}

// annotationsOf gives the gateway's own text for every finding of an agent report
// (host_check.Catalogue) and whether its fix command is one this gateway's checks produce
// (host_check.KnownFix). Title, explanation and fix command inside the report are the
// agent's free text.
func annotationsOf(body []byte) []FindingAnnotation {
	var r struct {
		Findings []struct {
			ID         string  `json:"id"`
			Subject    *string `json:"subject"`
			FixCommand *string `json:"fix_command"`
		} `json:"findings"`
	}
	out := []FindingAnnotation{}
	if json.Unmarshal(body, &r) != nil {
		return out
	}
	for _, f := range r.Findings {
		a := FindingAnnotation{ID: f.ID, Subject: f.Subject}
		if e, ok := host_check.Catalogue[f.ID]; ok {
			a.Title, a.Explanation = &e.Title, &e.Explanation
		}
		a.FixVerified = f.FixCommand != nil && host_check.KnownFix(f.ID, *f.FixCommand)
		out = append(out, a)
	}
	return out
}

// overviewSummary is the Server card of the overview. reported: at least one host has a
// report. The overview shows no Server card before the first one (FEAT-16), a card saying
// "keine offenen Befunde" would claim a check that never ran.
func (m *HostInventory) overviewSummary(ctx context.Context) (s *servercheck.ServersSummary, reported bool, err error) {
	hs, err := m.allHosts(ctx)
	if err != nil {
		return nil, false, err
	}
	s = &servercheck.ServersSummary{Hosts: int64(len(hs))}
	for _, h := range hs {
		if h.Status == "revoked" {
			s.Hosts--
			continue
		}
		reported = reported || h.LastReportAt != nil
		s.Findings.Critical += h.Counts.Critical
		s.Findings.High += h.Counts.High
		s.Findings.Medium += h.Counts.Medium
		s.Findings.Low += h.Counts.Low
		s.Findings.Info += h.Counts.Info
		s.Unreadable += h.Unreadable
		if h.Silent {
			s.Silent++
		}
	}
	as, err := m.storedAgents(ctx)
	if err != nil {
		return nil, false, err
	}
	var pending int64
	for _, a := range as {
		if a.Status == "pending" {
			pending++
		}
	}
	s.PendingAgents = &pending
	return s, reported, nil
}

func (m *HostInventory) agentView(ctx context.Context, a *storedAgent) (Agent, error) {
	v := Agent{ID: a.ID, Hostname: a.Hostname, KeyID: a.KeyID, Fingerprint: a.Fingerprint, Status: a.Status, Source: a.Source,
		CreatedAt: formatTime(a.Created), ConfirmedAt: formatTimeOrNil(a.Confirmed), RevokedAt: formatTimeOrNil(a.Revoked)}
	if a.Label != "" {
		l := a.Label
		v.Label = &l
	}
	if a.Status != "pending" {
		id := a.ID
		s, err := m.summaryOf(ctx, a.ID, a.Hostname, "agent", &id, a)
		if err != nil {
			return v, err
		}
		v.LastReportAt, v.Silent = s.LastReportAt, s.Silent
	}
	return v, nil
}

func (m *HostInventory) Agents(ctx context.Context, status string) ([]Agent, error) {
	as, err := m.storedAgents(ctx)
	if err != nil {
		return nil, err
	}
	out := []Agent{}
	for _, a := range as {
		if status != "" && a.Status != status {
			continue
		}
		v, err := m.agentView(ctx, a)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (m *HostInventory) agentByID(ctx context.Context, id string) (*Agent, error) {
	a, err := m.storedAgentBy(ctx, "id", id)
	if err != nil {
		return nil, err
	}
	v, err := m.agentView(ctx, a)
	return &v, err
}
