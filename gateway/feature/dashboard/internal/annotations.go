package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
)

func (s *DashboardService) listAnnotations(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.website(w, r)
	if !ok {
		return
	}
	q := &query{r: r}
	from, to := q.time("from"), q.time("to")
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/from", Detail: "from und to, from vor to"})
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
	bin := max(to.Sub(from)/annotationIncidentBudget, time.Second)
	if bins, err := stored_events.IncidentBins(ctx, s.store, ws.ID, from, to, bin); err == nil {
		items = append(items, incidentAnnotations(bins)...)
	}
	out := websites.AnnotationList{Site: ws.ID, From: timeText(from), To: timeText(to), Items: []websites.Annotation{}}
	items, out.Truncated = budgetAnnotations(items)
	for _, a := range items {
		if a.Ref != "" && !annotationReferencePattern.MatchString(a.Ref) {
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
	if rows, err := stored_events.WaveEvents(ctx, s.store, site, from.UnixMilli(), to.UnixMilli(), 400); err == nil {
		for _, e := range rows {
			a := websites.Annotation{T: timeText(e.Time), Ref: e.ID}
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
	if s.blocks == nil {
		return items
	}
	if rows, err := s.blocks.Kept(ctx); err == nil {
		for _, b := range rows {
			since, err1 := time.Parse(time.RFC3339, b.Since)
			if err1 != nil || since.Before(from) || !since.Before(to) {
				continue
			}
			items = append(items, websites.Annotation{T: b.Since, Until: b.Until, Kind: websites.AnnBlockLong, Ref: b.Incident.String(), NetClass: b.NetClass, DurationS: int64(b.DurationS),
				Count: int64(max(b.Level, 1))}) // the ladder step
		}
	}
	return items
}

// configAnnotations are mode and configuration changes (gateway-wide).
func (s *DashboardService) configAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	if cs, err := s.store.ConfigChanges(ctx, from, to, 200); err == nil {
		for _, c := range cs {
			a := websites.Annotation{T: timeText(c.Time), Kind: websites.AnnConfigChanged, ConfigSHA256: c.SHA256}
			if c.ModeFrom != "" && c.ModeTo != "" && c.ModeFrom != c.ModeTo {
				a.Kind, a.ModeFrom, a.ModeTo = websites.AnnModeChanged, c.ModeFrom, c.ModeTo
			}
			items = append(items, a)
		}
	}
	return items
}

// ruleRepositoryAnnotations are changes of the mode of a rule repository
// (gateway-wide, ADR-0004).
func (s *DashboardService) ruleRepositoryAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	rows, _, err := stored_events.ListEvents(ctx, s.store, stored_events.EventFilter{Type: events.RuleRepositorySwitched, From: from, To: to}, 0, 50)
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
		items = append(items, websites.Annotation{T: timeText(e.Time), Kind: websites.AnnRuleRepository, Ref: e.ID, Repository: d.Repository,
			EnforcementModeFrom: d.From, EnforcementModeTo: d.To, Actor: d.Actor, TokenLabel: d.TokenLabel})
	}
	return items
}

// agentBlockAnnotations are blocks set or lifted by an agent (gateway-wide,
// FEAT-13).
func (s *DashboardService) agentBlockAnnotations(ctx context.Context, from, to time.Time) []websites.Annotation {
	var items []websites.Annotation
	rows, _, err := stored_events.ListEvents(ctx, s.store, stored_events.EventFilter{Types: []string{events.BlockSet, events.BlockLifted}, From: from, To: to}, 0, 50)
	if err != nil {
		return items
	}
	for _, e := range rows {
		var body struct {
			Data struct {
				Effect     rules.Effect       `json:"effect"`
				Incident   decisions.Incident `json:"incident"`
				TokenLabel string             `json:"token_label"`
			} `json:"data"`
		}
		if json.Unmarshal(e.Body, &body) != nil {
			continue
		}
		d := body.Data
		a := websites.Annotation{T: timeText(e.Time), Kind: websites.AnnAgentBlockSet, Ref: d.Incident.String(), Actor: author.Agent, TokenLabel: d.TokenLabel, Effect: d.Effect}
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
	if s.monitor == nil {
		return items
	}
	for _, t := range s.monitor.Restarts(from, to) {
		items = append(items, websites.Annotation{T: timeText(t), Kind: websites.AnnRestart})
	}
	for _, g := range s.monitor.Gaps(from, to, now, 200) {
		items = append(items, websites.Annotation{T: timeText(g.From), Until: timeText(g.To), Kind: websites.AnnMonitoringGap})
	}
	return items
}

var annotationReferencePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// incidentAnnotations turns incident bins into markers (contracts v0.5,
// FEAT-04 fix round 1): a single incident is a marker at its time with its
// number; several are one grouped marker with t = bin start, until = bin
// end, count = incidents in the bin and ref = the newest of them.
func incidentAnnotations(bins []stored_events.IncidentBin) []websites.Annotation {
	out := make([]websites.Annotation, 0, len(bins))
	for _, b := range bins {
		a := websites.Annotation{T: timeText(b.Last), Kind: websites.AnnIncident}
		if b.N > 1 {
			a.T, a.Until, a.Count = timeText(b.Start), timeText(b.End), b.N
		}
		if annotationReferencePattern.MatchString(b.Incident.String()) {
			a.Ref = b.Incident.String()
		}
		out = append(out, a)
	}
	return out
}

// annotationIncidentBudget is the number of incident bins of one range.
const annotationIncidentBudget = 60

// annotationReserve is the capacity each kind keeps within MaxAnnotations: waves,
// restarts, configuration and mode changes and gaps are never pushed out
// by incidents. Capacity a kind does
// not use goes to the others, incidents first.
var annotationReserve = []struct {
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
	groups := make([][]websites.Annotation, len(annotationReserve))
	for _, a := range items {
		for i, r := range annotationReserve {
			if slices.Contains(r.kinds, a.Kind) {
				groups[i] = append(groups[i], a)
				break
			}
		}
	}
	take := make([]int, len(groups))
	left := websites.MaxAnnotations
	for i, g := range groups {
		take[i] = min(len(g), annotationReserve[i].n)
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
