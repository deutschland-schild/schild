package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/seclang"
)

const (
	maxAgentRespBytes = 1 << 20 // 1 MiB cap per gateway response
	maxErrSnippet     = 200     // cap error text kept from gateway answers (H6)
	defaultSyncEvery  = 30 * time.Second
	maxSyncWorkers    = 8
	fleetReasonPrefix = "[fleet:"
)

// Manager owns the Fleet Zone runtime: syncing attached headless gateways over
// their existing agent API, streaming live SSE events, propagating group blocks
// under the ADR-0013 guardrails, rolling out/lifting manual blocks, and
// managing own fleet rules.
type Manager struct {
	Store        *Store
	Client       *http.Client
	StreamClient *http.Client
	Events       *EventRing
	Metrics      *MetricsCache
	Log          *slog.Logger
	Now          func() time.Time
	reconcileCh  chan struct{}
}

// NewManager builds a Fleet Manager backed by st.
func NewManager(st *Store, client *http.Client, log *slog.Logger, now func() time.Time) *Manager {
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil // H6: never route internal gateway calls through an env proxy
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	streamClient := &http.Client{
		Timeout:   0, // SSE streams are long-lived; bounded by context cancellation
		Transport: client.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	return &Manager{
		Store:        st,
		Client:       client,
		StreamClient: streamClient,
		Events:       NewEventRing(defaultEventRingCap),
		Metrics:      NewMetricsCache(),
		Log:          log,
		Now:          now,
		reconcileCh:  make(chan struct{}, 1),
	}
}

// RunSync polls all attached gateways periodically until ctx is cancelled.
func (m *Manager) RunSync(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultSyncEvery
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.SyncAll(ctx)
		}
	}
}

// SyncAll syncs every registered gateway best-effort using a bounded worker pool
// so one slow or unreachable gateway does not stall the rest of the fleet.
func (m *Manager) SyncAll(ctx context.Context) {
	gws, err := m.Store.ListGateways()
	if err != nil {
		m.Log.Warn("fleet list gateways", "err", err)
		return
	}
	if len(gws) == 0 {
		return
	}
	workers := min(maxSyncWorkers, len(gws))
	jobs := make(chan Gateway, len(gws))
	for _, gw := range gws {
		jobs <- gw
	}
	close(jobs)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for gw := range jobs {
				if ctx.Err() != nil {
					return
				}
				if err := m.SyncGateway(ctx, gw.ID); err != nil {
					m.Log.Warn("fleet sync gateway", "gateway", gw.Name, "err", err)
				}
			}
		}()
	}
	wg.Wait()
}

// Overview returns the complete private Fleet Zone view (with gateway tokens
// stripped and all slices initialized non-nil, K1).
func (m *Manager) Overview() (Overview, error) {
	gws, err := m.Store.ListGateways()
	if err != nil {
		return Overview{}, err
	}
	groups, err := m.Store.ListGroups()
	if err != nil {
		return Overview{}, err
	}
	blocks, err := m.Store.ListBlocks(m.Now().UTC())
	if err != nil {
		return Overview{}, err
	}
	fleetRules, ver, err := m.Store.ListRules()
	if err != nil {
		return Overview{}, err
	}
	inbox, err := m.Store.ListInbox()
	if err != nil {
		return Overview{}, err
	}
	pubGws := make([]Gateway, 0, len(gws))
	sites := make([]WebsiteSnapshot, 0)
	okCount := 0
	for _, g := range gws {
		if g.Status == "ok" {
			okCount++
		}
		pub := g.Public()
		if gm, ok := m.Metrics.Get(g.ID); ok {
			gmCopy := gm
			pub.Metrics = &gmCopy
		}
		pubGws = append(pubGws, pub)
		sites = append(sites, g.Websites...)
	}
	return Overview{
		Gateways:      pubGws,
		Groups:        groups,
		Websites:      sites,
		Blocks:        blocks,
		Rules:         fleetRules,
		Inbox:         inbox,
		RuleVersion:   ver,
		GatewaysOK:    okCount,
		GatewaysTotal: len(pubGws),
		EventCount:    m.Events.Count(),
		LiveStreams:   m.Metrics.LiveStreamCount(),
	}, nil
}

// ── Validation helpers ──

func validateEndpoint(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("endpoint must be a valid http:// or https:// URL")
	}
	if u.User != nil {
		return "", errors.New("endpoint must not contain userinfo")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("endpoint must not contain a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("endpoint must not contain query or fragment")
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		isLoopback := host == "localhost"
		if !isLoopback {
			if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
				isLoopback = true
			}
		}
		if !isLoopback {
			return "", errors.New("plain http:// endpoint is allowed for loopback only; use https:// otherwise")
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// ── Groups ──

func (m *Manager) SaveGroup(g Group, mustExist bool) (Group, error) {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return Group{}, errors.New("group name is required")
	}
	if g.ID == "all" {
		return Group{}, errors.New("group id 'all' is reserved")
	}
	if mustExist {
		if _, err := m.Store.GetGroup(g.ID); err != nil {
			return Group{}, err
		}
	} else if g.ID == "" {
		g.ID = msg.NewID()
	}
	if g.BlockPropagation == "" {
		g.BlockPropagation = BlockPropOff
	}
	if !ValidBlockProp(g.BlockPropagation) {
		return Group{}, fmt.Errorf("invalid block_propagation %q", g.BlockPropagation)
	}
	if g.RuleRollout == "" {
		g.RuleRollout = RuleRolloutManual
	}
	if !ValidRuleRollout(g.RuleRollout) {
		return Group{}, fmt.Errorf("invalid rule_rollout %q", g.RuleRollout)
	}
	g.TenantID = DefaultTenant
	g.UpdatedAt = m.Now().UTC()
	if err := m.Store.PutGroup(g); err != nil {
		return Group{}, err
	}
	return g, nil
}

// ── Gateways ──

func (m *Manager) SaveGateway(g Gateway, mustExist bool) (Gateway, error) {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return Gateway{}, errors.New("gateway name is required")
	}
	ep, err := validateEndpoint(g.Endpoint)
	if err != nil {
		return Gateway{}, err
	}
	g.Endpoint = ep
	if mustExist {
		existing, err := m.Store.GetGateway(g.ID)
		if err != nil {
			return Gateway{}, err
		}
		if g.Token == "" {
			g.Token = existing.Token
		}
		g.CreatedAt = existing.CreatedAt
		g.Status = existing.Status
		g.Websites = existing.Websites
		g.LastSyncAt = existing.LastSyncAt
		g.LastError = existing.LastError
		g.Version = existing.Version
	} else {
		if g.ID == "" {
			g.ID = msg.NewID()
		}
		g.CreatedAt = m.Now().UTC()
		g.Status = "unreachable"
		g.Websites = make([]WebsiteSnapshot, 0)
	}
	if g.GroupID == "" {
		g.GroupID = "default"
	}
	if _, err := m.Store.GetGroup(g.GroupID); err != nil {
		return Gateway{}, fmt.Errorf("unknown group_id %q", g.GroupID)
	}
	g.TenantID = DefaultTenant
	if err := m.Store.PutGateway(g); err != nil {
		return Gateway{}, err
	}
	m.NotifyGatewaysChanged()
	return g.Public(), nil
}

// ── Gateway Agent-API Sync & Group Block Propagation ──

func (m *Manager) agentRequest(ctx context.Context, gw Gateway, method, path string, body any, out any) (int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, gw.Endpoint+path, r)
	if err != nil {
		return 0, err
	}
	if gw.Token != "" {
		req.Header.Set("Authorization", "Bearer "+gw.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAgentRespBytes))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// H6: cap error snippet to 200 runes and extract RFC 9457 code if present.
		var prob struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		snippet := truncateRunes(string(raw), maxErrSnippet)
		if json.Unmarshal(raw, &prob) == nil && prob.Code != "" {
			snippet = prob.Code
			if prob.Detail != "" {
				snippet += ": " + truncateRunes(prob.Detail, maxErrSnippet)
			}
		}
		return resp.StatusCode, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, snippet)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return resp.StatusCode, nil
}

// SyncGateway pulls status, websites, monitoring metrics, active block count,
// and recent incidents from one gateway's agent API and triggers group block
// propagation (suggest/auto) under ADR-0013.
func (m *Manager) SyncGateway(ctx context.Context, id string) error {
	gw, err := m.Store.GetGateway(id)
	if err != nil {
		return err
	}
	now := m.Now().UTC()

	// OpenAPI AgentStatus carries version inside overview.version (and profile
	// in settings.profile / overview.profile); keep top-level fields as fallback.
	var statusResp struct {
		NodeName string `json:"node_name"`
		Version  string `json:"version"`
		Profile  string `json:"profile"`
		Overview *struct {
			Version string `json:"version"`
			Profile string `json:"profile"`
		} `json:"overview"`
		Settings *struct {
			Profile string `json:"profile"`
		} `json:"settings"`
	}
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/status", nil, &statusResp); err != nil {
		// H5: atomic sync-field-only update; ignores if gateway was deleted concurrently.
		_ = m.Store.UpdateGatewaySync(gw.ID, "unreachable", "", truncateRunes(err.Error(), maxErrSnippet), nil, nil)
		return err
	}
	gwVersion := statusResp.Version
	if gwVersion == "" && statusResp.Overview != nil {
		gwVersion = statusResp.Overview.Version
	}
	status := "ok"
	var snaps []WebsiteSnapshot

	// OpenAPI WebsiteList (listWebsites): WebsiteSummary uses protection
	// (block|detect|off) and now (TrafficNow with stopped_share 0..1).
	var websitesResp struct {
		Websites []struct {
			ID         string   `json:"id"`
			Label      string   `json:"label"`
			Name       string   `json:"name"`
			Hosts      []string `json:"hosts"`
			Protection string   `json:"protection"`
			Mode       string   `json:"mode"`
			Status     string   `json:"status"`
			State      string   `json:"state"`
			Now        *struct {
				RequestsPerS         float64  `json:"requests_per_s"`
				StoppedShare         *float64 `json:"stopped_share"`
				LatencyTotalP95MS    *float64 `json:"latency_total_p95_ms"`
				LatencyOverheadP95MS *float64 `json:"latency_overhead_p95_ms"`
			} `json:"now"`
			Traffic24h *struct {
				Requests   int64   `json:"requests"`
				Stopped    int64   `json:"stopped"`
				LatencyP95 float64 `json:"latency_p95_ms"`
			} `json:"traffic_24h"`
		} `json:"websites"`
	}
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/websites", nil, &websitesResp); err == nil {
		snaps = make([]WebsiteSnapshot, 0, len(websitesResp.Websites))
		for _, w := range websitesResp.Websites {
			st := w.Status
			if st == "" {
				st = w.State
			}
			if st == "" {
				st = "ok"
			}
			if st == "attention" || st == "disrupted" {
				status = "attention"
			}
			lbl := w.Label
			if lbl == "" && len(w.Hosts) > 0 {
				lbl = w.Hosts[0]
			}
			if lbl == "" {
				lbl = w.Name
			}
			mode := w.Protection
			if mode == "" {
				mode = w.Mode
			}
			snap := WebsiteSnapshot{
				ID:        w.ID,
				Label:     lbl,
				GatewayID: gw.ID,
				Gateway:   gw.Name,
				GroupID:   gw.GroupID,
				Mode:      mode,
				Status:    st,
			}
			if w.Traffic24h != nil {
				snap.Requests24 = w.Traffic24h.Requests
				snap.Stopped24 = w.Traffic24h.Stopped
				snap.LatencyP95 = w.Traffic24h.LatencyP95
				if w.Traffic24h.Requests > 0 {
					snap.RequestsPerSec = float64(w.Traffic24h.Requests) / 86400.0
					snap.BlockedPct = (float64(w.Traffic24h.Stopped) / float64(w.Traffic24h.Requests)) * 100.0
				}
			}
			if w.Now != nil {
				snap.RequestsPerSec = w.Now.RequestsPerS
				if w.Now.StoppedShare != nil {
					snap.BlockedPct = *w.Now.StoppedShare * 100.0
				}
				if w.Now.LatencyTotalP95MS != nil {
					snap.LatencyP95 = *w.Now.LatencyTotalP95MS
				} else if w.Now.LatencyOverheadP95MS != nil {
					snap.LatencyP95 = *w.Now.LatencyOverheadP95MS
				}
			}
			snaps = append(snaps, snap)
		}
	}

	// Best-effort live monitoring snapshot (in-memory only, zero bbolt churn).
	// Matches OpenAPI MonitoringNow: traffic.{requests_per_s, stopped_share,
	// latency_total_p95_ms} and sites[] ([]SiteNow).
	var monResp struct {
		Traffic *struct {
			RequestsPerS         float64  `json:"requests_per_s"`
			StoppedShare         *float64 `json:"stopped_share"`
			LatencyTotalP95MS    *float64 `json:"latency_total_p95_ms"`
			LatencyOverheadP95MS *float64 `json:"latency_overhead_p95_ms"`
		} `json:"traffic"`
		Sites []struct {
			Site         string   `json:"site"`
			Label        string   `json:"label"`
			RequestsPerS float64  `json:"requests_per_s"`
			StoppedShare *float64 `json:"stopped_share"`
		} `json:"sites"`
	}
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/monitoring/now", nil, &monResp); err == nil && monResp.Traffic != nil {
		m.Metrics.Update(gw.ID, func(gm *GatewayMetrics) {
			gm.RequestsPerSec = monResp.Traffic.RequestsPerS
			if monResp.Traffic.StoppedShare != nil {
				gm.BlockedPct = *monResp.Traffic.StoppedShare * 100.0
			} else {
				gm.BlockedPct = 0
			}
			if monResp.Traffic.LatencyTotalP95MS != nil {
				gm.LatencyP95MS = *monResp.Traffic.LatencyTotalP95MS
			} else if monResp.Traffic.LatencyOverheadP95MS != nil {
				gm.LatencyP95MS = *monResp.Traffic.LatencyOverheadP95MS
			}
			gm.UpdatedAt = now
			if gm.StreamMode == "" {
				gm.StreamMode = "poll"
			}
		})
		if len(monResp.Sites) > 0 {
			bySite := make(map[string]int, len(monResp.Sites))
			byLabel := make(map[string]int, len(monResp.Sites))
			for i, s := range monResp.Sites {
				if s.Site != "" {
					bySite[s.Site] = i
				}
				if s.Label != "" {
					byLabel[s.Label] = i
				}
			}
			for i := range snaps {
				idx, ok := bySite[snaps[i].ID]
				if !ok && snaps[i].Label != "" {
					idx, ok = byLabel[snaps[i].Label]
				}
				if ok {
					sm := monResp.Sites[idx]
					snaps[i].RequestsPerSec = sm.RequestsPerS
					if sm.StoppedShare != nil {
						snaps[i].BlockedPct = *sm.StoppedShare * 100.0
					}
				}
			}
		}
	}

	// Best-effort active block count from OpenAPI listAgentBlocks (AgentBlockList.total).
	var blockList agentapi.BlockList
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/blocks?limit=1", nil, &blockList); err == nil {
		m.Metrics.Update(gw.ID, func(gm *GatewayMetrics) {
			gm.ActiveBlocks = blockList.Total
			gm.UpdatedAt = now
			if gm.StreamMode == "" {
				gm.StreamMode = "poll"
			}
		})
	}

	// H5: atomic update preserves concurrent SaveGateway changes and refuses to resurrect deleted gateways.
	if err := m.Store.UpdateGatewaySync(gw.ID, status, gwVersion, "", &now, snaps); err != nil {
		return err
	}

	// Re-read current group assignment in case it changed during sync.
	gw, err = m.Store.GetGateway(gw.ID)
	if err != nil {
		return nil
	}
	// Fallback event polling when live SSE streaming is not active.
	if gm, ok := m.Metrics.Get(gw.ID); !ok || gm.StreamMode != "sse" {
		m.pollGatewayEvents(ctx, gw)
	}
	grp, err := m.Store.GetGroup(gw.GroupID)
	if err != nil || grp.BlockPropagation == BlockPropOff {
		return nil
	}

	incQ := url.Values{}
	incQ.Set("from", now.Add(-24*time.Hour).Format(time.RFC3339))
	incQ.Set("to", now.Add(time.Minute).Format(time.RFC3339))
	incQ.Set("status", "blocked")
	incQ.Set("limit", "50")
	var incPage agentapi.IncidentPage
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/incidents?"+incQ.Encode(), nil, &incPage); err != nil {
		m.Log.Warn("fleet sync incidents", "gateway", gw.Name, "err", err)
		return nil
	}
	for _, inc := range incPage.Items {
		m.handleSourceIncident(ctx, gw, grp, inc)
	}
	return nil
}

func (m *Manager) handleSourceIncident(ctx context.Context, origin Gateway, grp Group, inc agentapi.Incident) {
	if inc.Status != "blocked" || inc.Block == nil || inc.Block.EndedAt != "" || inc.IP == "" || inc.Incident.IsZero() {
		return
	}
	// H3: loop prevention — skip incidents already created by fleet propagation.
	// Gateway stores agent block incident reasons as "agent <label>: <reason>",
	// so check both AgentReason (prefix) and Reason (contains).
	if strings.HasPrefix(inc.Block.AgentReason, fleetReasonPrefix) || strings.Contains(inc.Reason, fleetReasonPrefix) {
		return
	}
	incID := inc.Incident.String()
	if m.Store.IsIncidentSeen(origin.ID, incID) {
		return
	}
	// Guardrail: never auto-propagate zoned, private, cgnat, mobile, or tor addresses (G1/D29/ADR-0013).
	addr, err := netip.ParseAddr(strings.TrimSpace(inc.IP))
	if err != nil || addr.Zone() != "" || agentapi.ProtectedAddress(addr) {
		return
	}
	nc := strings.ToLower(strings.TrimSpace(inc.Block.NetClass.String()))
	if inc.Block.NetClass.Shared() || sharedNetClass(nc) {
		return
	}

	// M5: use remaining TTL from Until when available, capped at MaxAutoPropTTLSeconds (24 h).
	ttl := inc.Block.DurationS
	if inc.Block.Until != "" {
		if until, err := time.Parse(time.RFC3339, inc.Block.Until); err == nil {
			rem := int(until.Sub(m.Now().UTC()).Seconds())
			if rem < agentapi.MinBlockS {
				return // already expiring
			}
			ttl = rem
		}
	}
	if ttl < agentapi.MinBlockS {
		ttl = 3600
	}
	if ttl > MaxAutoPropTTLSeconds {
		ttl = MaxAutoPropTTLSeconds
	}
	reason := strings.TrimSpace(inc.Reason)
	if reason == "" {
		reason = "Gruppen-Sperre"
	}

	switch grp.BlockPropagation {
	case BlockPropSuggest:
		err := m.Store.PutInbox(InboxItem{
			ID:            msg.NewID(),
			TenantID:      DefaultTenant,
			Kind:          "block_suggest",
			Title:         fmt.Sprintf("Sperre aus %s auf Gruppe „%s“ ausrollen?", origin.Name, grp.Name),
			Detail:        fmt.Sprintf("%s (%s) · %s · Gruppen-Modus: Vorschlagen", addr.Unmap().String(), nc, reason),
			GroupID:       grp.ID,
			OriginGateway: origin.Name,
			IP:            addr.Unmap().String(),
			NetClass:      nc,
			DurationS:     ttl,
			Reason:        reason,
			SourceInc:     incID,
			CreatedAt:     m.Now().UTC(),
		})
		if err == nil {
			_ = m.Store.MarkIncidentSeen(origin.ID, incID)
		}
	case BlockPropAuto:
		_, err := m.RolloutBlock(ctx, RolloutBlockRequest{
			IP:            addr.Unmap().String(),
			NetClass:      nc,
			GroupID:       grp.ID,
			ExcludeGWID:   origin.ID,
			OriginGateway: origin.Name,
			OriginKind:    "group_auto",
			CreatedBy:     "group:" + grp.ID,
			DurationS:     ttl,
			Reason:        reason,
		})
		// H4: only mark seen if rollout succeeded on at least one target so transient outages retry on next sync.
		if err == nil {
			_ = m.Store.MarkIncidentSeen(origin.ID, incID)
		}
	}
}

// ── Block Rollout & Lift ──

type RolloutBlockRequest struct {
	IP            string `json:"ip"`
	NetClass      string `json:"net_class,omitempty"`
	GroupID       string `json:"group_id,omitempty"`   // "all" or group id
	GatewayID     string `json:"gateway_id,omitempty"` // optional single gateway target
	ExcludeGWID   string `json:"-"`
	OriginGateway string `json:"origin_gateway,omitempty"`
	OriginKind    string `json:"origin_kind,omitempty"` // manual | group_auto | group_suggest
	CreatedBy     string `json:"-"`
	DurationS     int    `json:"duration_s"`
	Reason        string `json:"reason"`
}

// sharedNetClass reports whether many people share one address: cgnat, mobile
// and tor exits are never blocked, also not through the fleet (concept 18 G1,
// D29). It mirrors the same guardrail in handleSourceIncident.
func sharedNetClass(nc string) bool {
	switch strings.ToLower(strings.TrimSpace(nc)) {
	case "cgnat", "mobile", "tor":
		return true
	}
	return false
}

// RolloutBlock deploys an expiring IP block to the chosen gateways in the
// operator's own fleet using POST /agent/v0/blocks (scope fleet:blocks).
//
// Every guardrail of a group propagation holds here too: a zoned IPv6 literal
// is refused (the zone belongs to the sender's host), protected ranges can
// never be blocked and cgnat, mobile and tor addresses are shared and stay
// unblocked.
func (m *Manager) RolloutBlock(ctx context.Context, req RolloutBlockRequest) (FleetBlock, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || addr.Zone() != "" {
		return FleetBlock{}, errors.New("valid IPv4 or IPv6 address required")
	}
	ip := addr.Unmap()
	if agentapi.ProtectedAddress(ip) {
		return FleetBlock{}, errors.New("private or special-use addresses cannot be blocked")
	}
	if sharedNetClass(req.NetClass) {
		return FleetBlock{}, errors.New("addresses of a shared network (cgnat, mobile, tor) cannot be blocked")
	}
	maxDur := agentapi.MaxBlockS(netclass.Hosting)
	if req.DurationS < agentapi.MinBlockS || req.DurationS > maxDur {
		return FleetBlock{}, fmt.Errorf("duration_s must be between %d and %d", agentapi.MinBlockS, maxDur)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Fleet-Sperre"
	}
	originKind := req.OriginKind
	if originKind == "" {
		originKind = "manual"
	}

	gws, err := m.Store.ListGateways()
	if err != nil {
		return FleetBlock{}, err
	}
	var targets []Gateway
	for _, gw := range gws {
		if gw.ID == req.ExcludeGWID {
			continue
		}
		if req.GatewayID != "" {
			if gw.ID == req.GatewayID {
				targets = append(targets, gw)
			}
			continue
		}
		if req.GroupID == "" || req.GroupID == "all" || gw.GroupID == req.GroupID {
			targets = append(targets, gw)
		}
	}
	if len(targets) == 0 {
		return FleetBlock{}, errors.New("no target gateways matched")
	}

	now := m.Now().UTC()
	// H3: put the loop-prevention tag as a prefix and truncate safely by UTF-8 runes.
	prefix := fmt.Sprintf("%s%s]", fleetReasonPrefix, originKind)
	if req.CreatedBy != "" {
		prefix = fmt.Sprintf("%s%s by %s]", fleetReasonPrefix, originKind, req.CreatedBy)
	}
	wireReason := truncateRunes(prefix+" "+reason, agentapi.MaxReason)

	incidents := make(map[string]string)
	targetNames := make([]string, 0, len(targets))
	results := make([]TargetResult, 0, len(targets))
	succeeded := 0

	for _, gw := range targets {
		targetNames = append(targetNames, gw.Name)
		var res agentapi.BlockResult
		code, callErr := m.agentRequest(ctx, gw, http.MethodPost, "/agent/v0/blocks", agentapi.BlockRequest{
			Target:        agentapi.BlockTargetName{Address: ip.String()},
			DurationS:     req.DurationS,
			Reason:        wireReason,
			OriginGateway: req.OriginGateway,
			GroupID:       req.GroupID,
		}, &res)
		if callErr != nil {
			m.Log.Warn("fleet rollout block failed on gateway", "gateway", gw.Name, "ip", ip.String(), "err", callErr)
			st := "unreachable"
			if code >= 400 && code < 500 {
				st = "refused"
			}
			results = append(results, TargetResult{
				GatewayID: gw.ID,
				Gateway:   gw.Name,
				Status:    st,
				Error:     truncateRunes(callErr.Error(), maxErrSnippet),
			})
			continue
		}
		succeeded++
		resInc := res.Incident.String()
		// H3: mark every returned incident as seen so it can never loop back.
		if !res.Incident.IsZero() {
			_ = m.Store.MarkIncidentSeen(gw.ID, resInc)
		}
		st := "blocked"
		if res.Effect == rules.EffectWouldBlock {
			st = "would_block"
		} else if !res.Changed {
			st = "already_blocked"
		}
		// H2: store incident for LiftBlock ONLY when this fleet call actually created it (Changed == true).
		if res.Changed && !res.Incident.IsZero() {
			incidents[gw.ID] = resInc
		}
		results = append(results, TargetResult{
			GatewayID: gw.ID,
			Gateway:   gw.Name,
			Status:    st,
			Incident:  resInc,
		})
	}

	// H1: if every target gateway refused or was unreachable, report an error instead of fake success.
	if succeeded == 0 {
		return FleetBlock{}, fmt.Errorf("block rollout failed on all %d target gateway(s): %s", len(targets), results[0].Error)
	}

	blk := FleetBlock{
		ID:            msg.NewID(),
		TenantID:      DefaultTenant,
		IP:            ip.String(),
		NetClass:      req.NetClass,
		GroupID:       req.GroupID,
		OriginGateway: req.OriginGateway,
		OriginKind:    originKind,
		CreatedBy:     req.CreatedBy,
		Reason:        reason,
		DurationS:     req.DurationS,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Duration(req.DurationS) * time.Second),
		Incidents:     incidents,
		Targets:       targetNames,
		Results:       results,
	}
	if err := m.Store.PutBlock(blk); err != nil {
		return FleetBlock{}, err
	}
	return blk, nil
}

// LiftBlock lifts a fleet block across every gateway where it was placed.
func (m *Manager) LiftBlock(ctx context.Context, blockID, reason string) error {
	blk, err := m.Store.GetBlock(blockID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		reason = "Fleet-Sperre aufgehoben"
	}
	for gwID, inc := range blk.Incidents {
		gw, err := m.Store.GetGateway(gwID)
		if err != nil {
			continue
		}
		_, _ = m.agentRequest(ctx, gw, http.MethodPost, "/agent/v0/incidents/"+inc+"/lift", agentapi.LiftRequest{Reason: reason}, nil)
	}
	return m.Store.DeleteBlock(blockID)
}

// ApproveInbox approves a suggested group block propagation item.
func (m *Manager) ApproveInbox(ctx context.Context, inboxID, actor string) (FleetBlock, error) {
	it, err := m.Store.GetInbox(inboxID)
	if err != nil {
		return FleetBlock{}, err
	}
	blk, err := m.RolloutBlock(ctx, RolloutBlockRequest{
		IP:            it.IP,
		NetClass:      it.NetClass,
		GroupID:       it.GroupID,
		OriginGateway: it.OriginGateway,
		OriginKind:    "group_suggest",
		CreatedBy:     actor,
		DurationS:     it.DurationS,
		Reason:        it.Reason,
	})
	if err != nil {
		return FleetBlock{}, err
	}
	_ = m.Store.DeleteInbox(inboxID)
	return blk, nil
}

// ── Fleet Rules (validated against contract/seclang) ──

func (m *Manager) CreateRule(name, groupID, action, text string) (FleetRule, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return FleetRule{}, errors.New("rule name is required")
	}
	if groupID == "" {
		groupID = "all"
	}
	if groupID != "all" {
		if _, err := m.Store.GetGroup(groupID); err != nil {
			return FleetRule{}, fmt.Errorf("unknown group_id %q", groupID)
		}
	}
	if action != "detect" && action != "block" {
		return FleetRule{}, errors.New("action must be detect or block")
	}
	maxAct := "observe"
	if action == "block" {
		maxAct = "block"
	}
	parsed, err := seclang.Validate(text, seclang.Options{MaxAction: maxAct})
	if err != nil {
		return FleetRule{}, fmt.Errorf("seclang validation failed: %w", err)
	}
	now := m.Now().UTC()
	r := FleetRule{
		ID:        fmt.Sprintf("%d", parsed.ID),
		TenantID:  DefaultTenant,
		Name:      name,
		GroupID:   groupID,
		Action:    action,
		SecLang:   strings.TrimSpace(text),
		CreatedAt: now,
		UpdatedAt: now,
	}
	ver, err := m.Store.PutRule(r)
	if err != nil {
		return FleetRule{}, err
	}
	r.Version = ver
	return r, nil
}
