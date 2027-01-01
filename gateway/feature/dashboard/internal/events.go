package internal

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

type eventGeo struct {
	Country  string         `json:"country"`
	City     string         `json:"city,omitempty"`
	ASN      uint32         `json:"asn"`
	ASOrg    string         `json:"as_org,omitempty"`
	NetClass netclass.Class `json:"net_class"`
}

// eventSummary is one row of a list, and what the event stream sends.
type eventSummary struct {
	ID        string             `json:"id"`
	Time      string             `json:"time"`
	Type      string             `json:"type"`
	Outcome   string             `json:"outcome,omitempty"`
	IP        string             `json:"ip,omitempty"`
	Geo       *eventGeo          `json:"geo,omitempty"`
	Method    string             `json:"method,omitempty"`
	Host      string             `json:"host,omitempty"`
	Path      string             `json:"path,omitempty"`
	Status    *int               `json:"status,omitempty"`
	Score     *int               `json:"score,omitempty"`
	Rules     []string           `json:"rules,omitempty"`
	Incident  decisions.Incident `json:"incident,omitzero"`
	SessionID string             `json:"session_id,omitempty"`
	Site      string             `json:"site,omitempty"`
	// WouldBlockReason: why a would_block request
	// was passed; only with outcome would_block.
	WouldBlockReason string `json:"would_block_reason,omitempty"`
	Summary          string `json:"summary,omitempty"`
}

// eventPage is the answer of listEvents.
type eventPage struct {
	Items         []eventSummary `json:"items"`
	NextCursor    *string        `json:"next_cursor"`
	TotalEstimate *int           `json:"total_estimate,omitempty"`
}

// eventDetail is the answer of getEvent.
type eventDetail struct {
	Event   json.RawMessage `json:"event"`
	Summary string          `json:"summary,omitempty"`
	Related []eventSummary  `json:"related,omitempty"`
}

type eventBody struct {
	Data struct {
		Client struct {
			Geo events.Geo `json:"geo"`
		} `json:"client"`
		WouldBlockReason string `json:"would_block_reason"`
	} `json:"data"`
}

func eventSummaryOf(e *stored_events.EventRow) eventSummary {
	s := eventSummary{ID: e.ID, Time: e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), Type: e.Type, Summary: e.Summary, Site: e.Site}
	if e.Type == events.RequestEvaluated || e.Type == events.RequestBlocked {
		s.Outcome, s.IP, s.Method, s.Host, s.Path, s.Incident, s.SessionID = e.Outcome, e.IP, e.Method, e.Host, e.Path, e.Incident, e.Session
		st, sc := e.Status, e.Score
		s.Status, s.Score = &st, &sc
		s.Rules = append([]string{}, e.Rules...)
		var b eventBody
		if json.Unmarshal(e.Body, &b) == nil {
			if g := b.Data.Client.Geo; g.Country != "" {
				s.Geo = &eventGeo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
			}
			if e.Outcome == decide.WouldBlock {
				s.WouldBlockReason = validReason(b.Data.WouldBlockReason)
			}
		}
	} else if e.Type == events.BlockSet || e.Type == events.BehaviourTriggered || e.Type == events.RateLimitExceeded {
		// Events about one address (a block set by hand or by an agent, a
		// scenario hit, a limit exceeded): the row names the address, where it
		// comes from and the incident, like a request row. Before, such a row
		// read "Hinweis, Ereignis" with every other column empty.
		s.IP, s.Incident, s.Host, s.Path = e.IP, e.Incident, e.Host, e.Path
		switch e.Outcome {
		case decide.Blocked, decide.WouldBlock:
			s.Outcome = e.Outcome
		case "block": // the action of a scenario or limit that blocked
			s.Outcome = decide.Blocked
		}
		var b eventBody
		if json.Unmarshal(e.Body, &b) == nil {
			if g := b.Data.Client.Geo; g.Country != "" {
				s.Geo = &eventGeo{Country: g.Country, City: g.City, ASN: g.ASN, ASOrg: g.ASOrg, NetClass: g.NetClass}
			}
		}
	} else if len(e.Rules) > 0 {
		s.Rules = append([]string{}, e.Rules...)
	}
	return s
}

func (s *DashboardService) listEvents(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := q.eventFilter()
	f.Site = s.siteParam(q)
	f.From, f.To = q.time("from"), q.time("to")
	q.breakdownFilters(&f, func(ua string) string { return uaclass.Name(s.bots, ua) })
	limit, cursor := q.limit(), q.cursor()
	if q.failed(w) {
		return
	}
	rows, next, err := stored_events.ListEvents(r.Context(), s.store, f, cursor, limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := eventPage{Items: []eventSummary{}, NextCursor: nextCursor(next)}
	for _, e := range rows {
		page.Items = append(page.Items, eventSummaryOf(e))
	}
	writeJSON(w, 200, page)
}

func (s *DashboardService) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		problem(w, 404, "not_found", "Dieses Ereignis gibt es nicht (mehr).", nil)
		return
	}
	e, err := stored_events.GetEvent(r.Context(), s.store, id)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, 404, "not_found", "Dieses Ereignis gibt es nicht (mehr). Ereignisse werden nach der eingestellten Frist gelöscht.", nil)
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	d := eventDetail{Event: json.RawMessage(e.Body), Summary: e.Summary}
	if rel, err := stored_events.Related(r.Context(), s.store, e, 10*time.Minute, 20); err == nil {
		for _, x := range rel {
			d.Related = append(d.Related, eventSummaryOf(x))
		}
	}
	writeJSON(w, 200, d)
}
