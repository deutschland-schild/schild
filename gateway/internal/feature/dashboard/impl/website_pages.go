package impl

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// v0.5 (FEAT-04): the read-only pages of a website besides the list and the
// alert feed - annotations (metrics timeline), the incident list and the
// agent API call log.

// ---------------------------------------------------------------- annotations

func (s *DashboardService) listAnnotations(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.website(w, r)
	if !ok {
		return
	}
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		q.errs = append(q.errs, FieldError{Pointer: "#/query/from", Detail: "from und to, from vor to"})
	}
	if q.failed(w) {
		return
	}
	ctx := r.Context()
	now := s.now()
	items := s.websiteAnnotations(ctx, ws.ID, from, to, now)
	// Incidents of this website (index incidents(site, time)), counted in
	// bins so that a dense attack becomes a few markers instead of pushing
	// every other marker out.
	bin := max(to.Sub(from)/annIncidentBudget, time.Second)
	if bins, err := s.St.IncidentBins(ctx, ws.ID, from, to, bin); err == nil {
		items = append(items, incidentAnnotations(bins)...)
	}
	out := websites.AnnotationList{Site: ws.ID, From: ts(from), To: ts(to), Items: []websites.Annotation{}}
	items, out.Truncated = budgetAnnotations(items)
	for _, a := range items {
		if a.Ref != "" && !annRefRe.MatchString(a.Ref) {
			a.Ref = ""
		}
		out.Items = append(out.Items, a)
	}
	writeJSON(w, 200, out)
}

// websiteAnnotations are the annotation markers of one website: waves,
// long blocks of data-centre addresses, mode, configuration and rule
// repository changes, blocks set or lifted by an agent, restarts and gaps
// (gateway-wide where noted).
func (s *DashboardService) websiteAnnotations(ctx context.Context, site string, from, to, now time.Time) []websites.Annotation {
	var items []websites.Annotation
	items = append(items, s.waveAnnotations(ctx, site, from, to)...)
	items = append(items, s.blockAnnotations(ctx, from, to)...)
	items = append(items, s.configAnnotations(ctx, from, to)...)
	items = append(items, s.ruleRepositoryAnnotations(ctx, from, to)...)
	items = append(items, s.agentBlockAnnotations(ctx, from, to)...)
	items = append(items, s.monitorAnnotations(from, to, now)...)
	return items
}

// waveAnnotations are the waves of this website (events of type
// distributed.detected and .ended, partial index events_wave).
func (s *DashboardService) waveAnnotations(ctx context.Context, site string, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	if rows, err := s.St.WaveEvents(ctx, site, from.UnixMilli(), to.UnixMilli(), 400); err == nil {
		for _, e := range rows {
			a := websites.Annotation{T: ts(e.Time), Ref: e.ID}
			var body struct {
				Data struct {
					Detector  string `json:"detector"`
					Senders   int64  `json:"senders"`
					WaveID    string `json:"wave_id"`
					DurationS int64  `json:"duration_s"`
				} `json:"data"`
			}
			_ = json.Unmarshal(e.Body, &body)
			a.Detector = body.Data.Detector
			if e.Type == events.DistributedDetected {
				a.Kind, a.Count = websites.AnnWaveDetected, body.Data.Senders
			} else {
				a.Kind = websites.AnnWaveEnded
				if body.Data.WaveID != "" {
					a.Ref = body.Data.WaveID
				}
				a.DurationS = body.Data.DurationS
			}
			if a.Detector == "" {
				a.Detector = ""
			}
			items = append(items, a)
		}
	}
	return items
}

// blockAnnotations are long blocks of data-centre addresses (gateway-wide,
// FEAT-05 amendment).
func (s *DashboardService) blockAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	if rows, err := s.St.ListBlocks(ctx); err == nil {
		for _, b := range rows {
			since, err1 := time.Parse(time.RFC3339, b.Since)
			if err1 != nil || since.Before(from) || !since.Before(to) {
				continue
			}
			items = append(items, websites.Annotation{T: b.Since, Until: b.Until, Kind: websites.AnnBlockLong, Ref: b.Incident, NetClass: b.NetClass, DurationS: int64(b.DurationS),
				Count: int64(max(b.Level, 1))}) // the ladder step
		}
	}
	return items
}

// configAnnotations are mode and configuration changes (gateway-wide).
func (s *DashboardService) configAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	if cs, err := s.St.ConfigChanges(ctx, from, to, 200); err == nil {
		for _, c := range cs {
			a := websites.Annotation{T: ts(c.Time), Kind: websites.AnnConfigChanged, ConfigSHA256: c.SHA256}
			if c.ModeFrom != "" && c.ModeTo != "" && c.ModeFrom != c.ModeTo {
				a.Kind, a.ModeFrom, a.ModeTo = websites.AnnModeChanged, c.ModeFrom, c.ModeTo
			}
			items = append(items, a)
		}
	}
	return items
}

// ruleRepositoryAnnotations are changes of the state of a rule repository
// (gateway-wide, ADR-0004).
func (s *DashboardService) ruleRepositoryAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	rows, _, err := s.St.ListEvents(ctx, store.EventFilter{Type: events.RuleRepositorySwitched, From: from, To: to}, 0, 50)
	if err != nil {
		return items
	}
	for _, e := range rows {
		var body struct {
			Data events.RepositorySwitched `json:"data"`
		}
		if json.Unmarshal(e.Body, &body) != nil {
			continue
		}
		d := body.Data
		items = append(items, websites.Annotation{T: ts(e.Time), Kind: websites.AnnRuleRepository, Ref: e.ID, Repository: d.Repository,
			StateFrom: d.From, StateTo: d.To, Actor: d.Actor, TokenLabel: d.TokenLabel})
	}
	return items
}

// agentBlockAnnotations are blocks set or lifted by an agent (gateway-wide,
// FEAT-13).
func (s *DashboardService) agentBlockAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	rows, _, err := s.St.ListEvents(ctx, store.EventFilter{Types: []string{events.BlockSet, events.BlockLifted}, From: from, To: to}, 0, 50)
	if err != nil {
		return items
	}
	for _, e := range rows {
		var body struct {
			Data struct {
				Effect     string `json:"effect"`
				Incident   string `json:"incident"`
				TokenLabel string `json:"token_label"`
			} `json:"data"`
		}
		if json.Unmarshal(e.Body, &body) != nil {
			continue
		}
		d := body.Data
		a := websites.Annotation{T: ts(e.Time), Kind: websites.AnnAgentBlockSet, Ref: d.Incident, Actor: rules.ByAgent, TokenLabel: d.TokenLabel, Effect: d.Effect}
		if e.Type == events.BlockLifted {
			a.Kind = websites.AnnAgentBlockLifted
		}
		items = append(items, a)
	}
	return items
}

// monitorAnnotations are restarts and monitoring gaps (gateway-wide).
func (s *DashboardService) monitorAnnotations(from, to, now time.Time) []websites.Annotation {
	var items []websites.Annotation
	if s.Monitor == nil {
		return items
	}
	for _, t := range s.Monitor.Restarts(from, to) {
		items = append(items, websites.Annotation{T: ts(t), Kind: websites.AnnRestart})
	}
	for _, g := range s.Monitor.Gaps(from, to, now, 200) {
		items = append(items, websites.Annotation{T: ts(g.From), Until: ts(g.To), Kind: websites.AnnMonitoringGap})
	}
	return items
}

var annRefRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// incidentAnnotations turns incident bins into markers (contracts v0.5,
// FEAT-04 fix round 1): a single incident is a marker at its time with its
// number; several are one grouped marker with t = bin start, until = bin
// end, count = incidents in the bin and ref = the newest of them.
func incidentAnnotations(bins []store.IncidentBin) []websites.Annotation {
	out := make([]websites.Annotation, 0, len(bins))
	for _, b := range bins {
		a := websites.Annotation{T: ts(b.Last), Kind: websites.AnnIncident}
		if b.N > 1 {
			a.T, a.Until, a.Count = ts(b.Start), ts(b.End), b.N
		}
		if annRefRe.MatchString(b.Incident) {
			a.Ref = b.Incident
		}
		out = append(out, a)
	}
	return out
}

// annIncidentBudget is the number of incident bins of one range.
const annIncidentBudget = 60

// annReserve is the capacity each kind keeps within MaxAnnotations: waves,
// restarts, configuration and mode changes and gaps are never pushed out
// by incidents. Capacity a kind does
// not use goes to the others, incidents first.
var annReserve = []struct {
	kinds []string
	n     int
}{
	{[]string{websites.AnnRestart}, 30},
	{[]string{websites.AnnConfigChanged, websites.AnnModeChanged}, 30},
	{[]string{websites.AnnMonitoringGap}, 30},
	{[]string{websites.AnnWaveDetected, websites.AnnWaveEnded}, 30},
	{[]string{websites.AnnBlockLong}, 20},
	{[]string{websites.AnnRuleRepository}, 10},
	{[]string{websites.AnnIncident}, websites.MaxAnnotations - 150},
}

// budgetAnnotations keeps at most MaxAnnotations markers, the newest of
// each kind within its reserve, and sorts them by time; truncated is true
// when one was left out.
func budgetAnnotations(items []websites.Annotation) ([]websites.Annotation, bool) {
	groups := make([][]websites.Annotation, len(annReserve))
	for _, a := range items {
		for i, r := range annReserve {
			if slices.Contains(r.kinds, a.Kind) {
				groups[i] = append(groups[i], a)
				break
			}
		}
	}
	take := make([]int, len(groups))
	left := websites.MaxAnnotations
	for i, g := range groups {
		take[i] = min(len(g), annReserve[i].n)
		left -= take[i]
	}
	// Spare capacity: incidents first, then the others in order.
	order := []int{len(groups) - 1}
	for i := 0; i < len(groups)-1; i++ {
		order = append(order, i)
	}
	for _, i := range order {
		extra := min(len(groups[i])-take[i], left)
		take[i] += extra
		left -= extra
	}
	var out []websites.Annotation
	truncated := false
	for i, g := range groups {
		sort.SliceStable(g, func(a, b int) bool { return g[a].T < g[b].T })
		if len(g) > take[i] {
			truncated = true
			g = g[len(g)-take[i]:] // the newest
		}
		out = append(out, g...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out, truncated
}

// ---------------------------------------------------------------- incidents

// IncidentPage is listIncidents.
type IncidentPage struct {
	Items      []Incident `json:"items"`
	NextCursor *string    `json:"next_cursor"`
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
		q.errs = append(q.errs, FieldError{Pointer: "#/query/from", Detail: "höchstens 31 Tage, from vor to"})
	}
	var bms int64
	var bid string
	if c := r.URL.Query().Get("cursor"); c != "" {
		ms, id, ok := strings.Cut(strings.TrimPrefix(c, "i"), "_")
		n, err := strconv.ParseInt(ms, 10, 64)
		if !ok || err != nil || !strings.HasPrefix(c, "i") || !incRe.MatchString(id) {
			q.errs = append(q.errs, FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		bms, bid = n, id
	}
	if q.failed(w) {
		return
	}
	rows, err := s.St.IncidentsInRange(r.Context(), from, to, store.IncidentFilter{Site: site, Status: status}, bms, bid, limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := IncidentPage{Items: []Incident{}}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		c := "i" + strconv.FormatInt(last.Time.UnixMilli(), 10) + "_" + last.Incident
		page.NextCursor = &c
	}
	for _, in := range rows {
		page.Items = append(page.Items, s.incidentView(r.Context(), in))
	}
	writeJSON(w, 200, page)
}

// ---------------------------------------------------------------- agent calls

// AgentTokenInfo, AgentCall and AgentCallLog are listAgentCalls.
type AgentTokenInfo struct {
	ID         string  `json:"id"`
	Scope      string  `json:"scope"`
	Label      string  `json:"label,omitempty"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  string  `json:"expires_at"`
	RevokedAt  *string `json:"revoked_at"`
	LastUsedAt *string `json:"last_used_at"`
}

type AgentCall struct {
	TokenID string `json:"token_id"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Status  int    `json:"status"`
	Rows    int    `json:"rows"`
	Bytes   int64  `json:"bytes"`
}

type AgentCallLog struct {
	Enabled    bool             `json:"enabled"`
	LogDays    int              `json:"log_days"`
	Tokens     []AgentTokenInfo `json:"tokens"`
	Items      []AgentCall      `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

var (
	tokenIDRe = regexp.MustCompile(`^tok_[0-9a-f]{12}$`)
	opRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func (s *DashboardService) listAgentCalls(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	token := q.str("token", 16, tokenIDRe)
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	now := s.now()
	if to.IsZero() {
		to = now.Add(time.Second)
	}
	if from.IsZero() {
		from = to.Add(-30 * 24 * time.Hour)
	}
	c := s.Config().AgentAPI
	out := AgentCallLog{Enabled: s.agentAPIState(r.Context()).Enabled, LogDays: min(max(c.LogDays, 1), 90), Tokens: []AgentTokenInfo{}, Items: []AgentCall{}}
	ctx := r.Context()
	toks, err := s.St.ListAgentTokens(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	last, _ := s.St.LastAgentUse(ctx)
	for _, t := range toks {
		if len(out.Tokens) == 256 || !tokenIDRe.MatchString(t.ID) {
			continue
		}
		info := AgentTokenInfo{ID: t.ID, Scope: t.Scope, Label: t.Label, CreatedAt: ts(t.Created), ExpiresAt: ts(t.Expires), RevokedAt: tsp(t.RevokedAt)}
		if len(info.Label) > 64 {
			info.Label = info.Label[:64]
		}
		if u, ok := last[t.ID]; ok {
			info.LastUsedAt = tsp(u)
		}
		out.Tokens = append(out.Tokens, info)
	}
	calls, seqs, err := s.St.AgentCallsInRange(ctx, from, to, token, cursor, limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(calls) > limit {
		calls, seqs = calls[:limit], seqs[:limit]
		out.NextCursor = nextCursor(seqs[len(seqs)-1])
	}
	for _, c := range calls {
		if !tokenIDRe.MatchString(c.TokenID) || !opRe.MatchString(c.Op) {
			continue
		}
		out.Items = append(out.Items, AgentCall{TokenID: c.TokenID, Time: ts(c.Time), Op: c.Op, Status: min(max(c.Status, 100), 599), Rows: max(c.Rows, 0), Bytes: max(c.Bytes, 0)})
	}
	writeJSON(w, 200, out)
}
