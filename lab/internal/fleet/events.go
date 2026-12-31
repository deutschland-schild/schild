package fleet

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultEventRingCap = 2000
	defaultEventLimit   = 200
	maxEventLimit       = 1000
	maxSSELineBytes     = 256 << 10 // 256 KiB per SSE line
)

// EventRing is a thread-safe in-memory ring buffer for live fleet events.
// Keeping events in memory avoids bbolt fsync overhead at high event rates.
type EventRing struct {
	mu    sync.RWMutex
	cap   int
	items []FleetEvent
	seen  map[string]struct{}
}

// NewEventRing builds an EventRing with the given capacity.
func NewEventRing(capacity int) *EventRing {
	if capacity <= 0 {
		capacity = defaultEventRingCap
	}
	return &EventRing{
		cap:   capacity,
		items: make([]FleetEvent, 0, min(capacity, 256)),
		seen:  make(map[string]struct{}, min(capacity, 256)),
	}
}

func eventKey(gwID, evID string) string { return gwID + ":" + evID }

// Add inserts ev into the ring buffer if not already present.
func (r *EventRing) Add(ev FleetEvent) bool {
	if ev.ID == "" || ev.GatewayID == "" {
		return false
	}
	key := eventKey(ev.GatewayID, ev.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[key]; ok {
		return false
	}
	if len(r.items) >= r.cap {
		oldest := r.items[0]
		delete(r.seen, eventKey(oldest.GatewayID, oldest.ID))
		copy(r.items, r.items[1:])
		r.items[len(r.items)-1] = ev
	} else {
		r.items = append(r.items, ev)
	}
	r.seen[key] = struct{}{}
	return true
}

// Count returns the number of buffered events.
func (r *EventRing) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.items)
}

// Query returns matching events ordered newest-first (always non-nil).
func (r *EventRing) Query(f EventFilter) []FleetEvent {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultEventLimit
	}
	if limit > maxEventLimit {
		limit = maxEventLimit
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))

	r.mu.RLock()
	defer r.mu.RUnlock()
	// Pre-allocate with a constant cap independent of user-supplied f.Limit.
	out := make([]FleetEvent, 0, min(defaultEventLimit, len(r.items)))
	for i := len(r.items) - 1; i >= 0 && len(out) < limit; i-- {
		ev := r.items[i]
		if f.GroupID != "" && ev.GroupID != f.GroupID {
			continue
		}
		if f.GatewayID != "" && ev.GatewayID != f.GatewayID {
			continue
		}
		if f.Site != "" && ev.Site != f.Site {
			continue
		}
		if f.Outcome != "" && ev.Outcome != f.Outcome {
			continue
		}
		if f.MinScore > 0 && ev.Score < f.MinScore {
			continue
		}
		if q != "" {
			hay := strings.ToLower(ev.Gateway + " " + ev.Site + " " + ev.Type + " " + ev.RuleID + " " + ev.Summary + " " + ev.NetClass + " " + ev.IncidentID)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

// MetricsCache stores the latest in-memory GatewayMetrics per gateway ID.
type MetricsCache struct {
	mu   sync.RWMutex
	data map[string]GatewayMetrics
}

func NewMetricsCache() *MetricsCache {
	return &MetricsCache{data: make(map[string]GatewayMetrics)}
}

func (c *MetricsCache) Get(gwID string) (GatewayMetrics, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.data[gwID]
	return m, ok
}

func (c *MetricsCache) Update(gwID string, fn func(*GatewayMetrics)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.data[gwID]
	fn(&cur)
	c.data[gwID] = cur
}

func (c *MetricsCache) Delete(gwID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, gwID)
}

func (c *MetricsCache) LiveStreamCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for _, m := range c.data {
		if m.StreamMode == "sse" {
			n++
		}
	}
	return n
}

// agentEventWire is the minimal subset of contract/agentapi.Event fields
// needed for the fleet live event monitor. OpenAPI AgentEvent carries matched
// rule IDs in `rules` ([]string); `rule_id` is kept as fallback.
type agentEventWire struct {
	ID       string   `json:"id"`
	Time     string   `json:"time"`
	Site     string   `json:"site"`
	Type     string   `json:"type"`
	Outcome  string   `json:"outcome"`
	Score    int      `json:"score"`
	Rules    []string `json:"rules"`
	RuleID   string   `json:"rule_id"`
	Summary  string   `json:"summary"`
	Incident string   `json:"incident"`
	Geo      *struct {
		NetClass string `json:"net_class"`
	} `json:"geo"`
}

func toFleetEvent(gw Gateway, w agentEventWire, source string, fallbackNow time.Time) FleetEvent {
	ts := fallbackNow
	if w.Time != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, w.Time); err == nil {
			ts = parsed.UTC()
		} else if parsed, err := time.Parse(time.RFC3339, w.Time); err == nil {
			ts = parsed.UTC()
		}
	}
	nc := ""
	if w.Geo != nil {
		nc = w.Geo.NetClass
	}
	ruleID := w.RuleID
	if ruleID == "" && len(w.Rules) > 0 {
		ruleID = w.Rules[0]
	}
	return FleetEvent{
		ID:         w.ID,
		Time:       ts,
		GatewayID:  gw.ID,
		Gateway:    gw.Name,
		GroupID:    gw.GroupID,
		Site:       w.Site,
		Type:       w.Type,
		Outcome:    w.Outcome,
		Score:      w.Score,
		NetClass:   nc,
		RuleID:     ruleID,
		Summary:    truncateRunes(w.Summary, maxErrSnippet),
		IncidentID: w.Incident,
		Source:     source,
	}
}

// NotifyGatewaysChanged nudges RunStreams to reconcile active SSE subscribers
// immediately after a gateway is added, updated, or deleted.
func (m *Manager) NotifyGatewaysChanged() {
	if m.reconcileCh == nil {
		return
	}
	select {
	case m.reconcileCh <- struct{}{}:
	default:
	}
}

// RunStreams maintains one live SSE subscription (GET /agent/v0/events/stream)
// per attached gateway until ctx is cancelled, falling back cleanly to poll
// mode for gateways that do not expose /events/stream.
func (m *Manager) RunStreams(ctx context.Context) {
	type activeStream struct {
		endpoint string
		token    string
		groupID  string
		cancel   context.CancelFunc
	}
	active := make(map[string]activeStream)
	reconcile := func() {
		gws, err := m.Store.ListGateways()
		if err != nil {
			return
		}
		want := make(map[string]Gateway, len(gws))
		for _, gw := range gws {
			want[gw.ID] = gw
		}
		// Stop streams for deleted or reconfigured gateways.
		for id, st := range active {
			gw, ok := want[id]
			if !ok || gw.Endpoint != st.endpoint || gw.Token != st.token || gw.GroupID != st.groupID {
				st.cancel()
				delete(active, id)
				if !ok {
					m.Metrics.Delete(id)
				}
			}
		}
		// Start streams for newly added or updated gateways.
		for id, gw := range want {
			if _, ok := active[id]; ok {
				continue
			}
			gctx, gcancel := context.WithCancel(ctx)
			active[id] = activeStream{
				endpoint: gw.Endpoint,
				token:    gw.Token,
				groupID:  gw.GroupID,
				cancel:   gcancel,
			}
			go m.streamGatewayLoop(gctx, gw)
		}
	}

	reconcile()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	defer func() {
		for _, st := range active {
			st.cancel()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.reconcileCh:
			reconcile()
		case <-tick.C:
			reconcile()
		}
	}
}

// syncDebouncer rate-limits SSE-triggered gateway syncs to at most one per
// minGap while guaranteeing a trailing sync when blocked events arrive during
// the cooldown window (so no rapid follow-up block is ever dropped).
type syncDebouncer struct {
	mu    sync.Mutex
	last  time.Time
	timer *time.Timer
}

func (d *syncDebouncer) trigger(ctx context.Context, minGap time.Duration, now func() time.Time, fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	since := now().Sub(d.last)
	if since >= minGap {
		d.last = now()
		if d.timer != nil {
			d.timer.Stop()
			d.timer = nil
		}
		go fn()
		return
	}
	if d.timer == nil {
		delay := minGap - since
		d.timer = time.AfterFunc(delay, func() {
			d.mu.Lock()
			d.timer = nil
			if ctx.Err() != nil {
				d.mu.Unlock()
				return
			}
			d.last = now()
			d.mu.Unlock()
			fn()
		})
	}
}

func (d *syncDebouncer) stop() {
	d.mu.Lock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

func (m *Manager) streamGatewayLoop(ctx context.Context, gw Gateway) {
	var lastID string
	backoff := 2 * time.Second
	debouncer := &syncDebouncer{}
	defer debouncer.stop()

	for {
		if ctx.Err() != nil {
			return
		}
		nextID, mode, connected := m.consumeEventStream(ctx, gw, lastID, debouncer)
		if nextID != "" {
			lastID = nextID
		}
		if ctx.Err() != nil {
			return
		}
		if mode == "poll" {
			// Gateway returned 404; stay in poll mode and recheck later.
			m.Metrics.Update(gw.ID, func(gm *GatewayMetrics) { gm.StreamMode = "poll" })
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Minute):
			}
			continue
		}
		m.Metrics.Update(gw.ID, func(gm *GatewayMetrics) {
			if gm.StreamMode == "sse" {
				gm.StreamMode = "poll"
			}
		})
		if connected {
			backoff = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (m *Manager) consumeEventStream(ctx context.Context, gw Gateway, lastID string, debouncer *syncDebouncer) (string, string, bool) {
	// Stream without min_score=1 so zero-score block events (schild.block.set.v1,
	// behaviour blocks) also arrive immediately for fast group propagation.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gw.Endpoint+"/agent/v0/events/stream", nil)
	if err != nil {
		return lastID, "off", false
	}
	req.Header.Set("Accept", "text/event-stream")
	if gw.Token != "" {
		req.Header.Set("Authorization", "Bearer "+gw.Token)
	}
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := m.StreamClient.Do(req)
	if err != nil {
		return lastID, "off", false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return lastID, "poll", false
	}
	if resp.StatusCode != http.StatusOK {
		return lastID, "off", false
	}

	m.Metrics.Update(gw.ID, func(gm *GatewayMetrics) { gm.StreamMode = "sse" })

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 16<<10), maxSSELineBytes)
	var frameID, frameEvent string
	var dataBuf strings.Builder

	flushFrame := func() {
		if dataBuf.Len() == 0 {
			frameID, frameEvent = "", ""
			return
		}
		if frameEvent == "" || frameEvent == "event" {
			var w agentEventWire
			if json.Unmarshal([]byte(dataBuf.String()), &w) == nil && w.ID != "" {
				if frameID != "" {
					lastID = frameID
				} else {
					lastID = w.ID
				}
				// Skip unremarkable zero-score passed requests to keep the ring signal-rich.
				if w.Outcome == "passed" && w.Score == 0 {
					frameID, frameEvent = "", ""
					dataBuf.Reset()
					return
				}
				ev := toFleetEvent(gw, w, "sse", m.Now().UTC())
				m.Events.Add(ev)
				// Fast block_propagation trigger on blocked events (coalesced per gateway).
				if ev.Outcome == "blocked" {
					debouncer.trigger(ctx, 2*time.Second, m.Now, func() {
						sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
						defer cancel()
						_ = m.SyncGateway(sctx, gw.ID)
					})
				}
			}
		}
		frameID, frameEvent = "", ""
		dataBuf.Reset()
	}

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flushFrame()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "id:"); ok {
			frameID = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "event:"); ok {
			frameEvent = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(strings.TrimSpace(v))
		}
	}
	return lastID, "sse", true
}

// pollGatewayEvents fetches recent events via GET /agent/v0/events as fallback
// when live SSE streaming is not active on gw.
func (m *Manager) pollGatewayEvents(ctx context.Context, gw Gateway) {
	now := m.Now().UTC()
	from := now.Add(-1 * time.Hour)
	to := now.Add(time.Minute)
	q := url.Values{}
	q.Set("from", from.Format(time.RFC3339))
	q.Set("to", to.Format(time.RFC3339))
	q.Set("limit", "50")

	var page struct {
		Items []agentEventWire `json:"items"`
	}
	if _, err := m.agentRequest(ctx, gw, http.MethodGet, "/agent/v0/events?"+q.Encode(), nil, &page); err != nil {
		return
	}
	for _, w := range page.Items {
		if w.ID == "" {
			continue
		}
		m.Events.Add(toFleetEvent(gw, w, "poll", now))
	}
}
