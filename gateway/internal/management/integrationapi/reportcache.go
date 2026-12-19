package integrationapi

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/events"
	contract "github.com/deutschland-schild/schild/contract/integration"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

type cacheEntry struct {
	at   time.Time
	body []byte
}

// reportCache answers a report asked again within contract.ReportCache from
// memory, per website and query. The key holds the website of the session.
type reportCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func (c *reportCache) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || now.Sub(e.at) >= contract.ReportCache || now.Before(e.at) {
		return nil, false
	}
	return e.body, true
}

func (c *reportCache) put(key string, body []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]cacheEntry{}
	}
	if len(c.m) >= 2048 {
		for k, e := range c.m {
			if now.Sub(e.at) >= contract.ReportCache {
				delete(c.m, k)
			}
		}
		if len(c.m) >= 2048 {
			c.m = map[string]cacheEntry{}
		}
	}
	c.m[key] = cacheEntry{at: now, body: body}
}

// reportKey is the cache key of a report: the website of the session, the
// range and filters as asked, and whether the period before is compared. A
// range up to now moves with every call: its key is the range as asked, so
// the report is answered from memory for its cache time.
func reportKey(q url.Values, website, compare string, filters []string) string {
	q.Del("compare")
	q.Del("filter")
	return strings.Join([]string{website, q.Encode(), compare, strings.Join(filters, "\x00")}, "\x01")
}

var incidentRe = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

// markerBudget is the number of incident markers of one range.
const markerBudget = 60

// markers are the incidents and waves of this website in a range. What
// holds for the whole gateway (restarts, changes of the configuration,
// blocks, gaps of the monitoring) is no marker here: it tells of the
// server and of other websites.
func (s *Server) markers(ctx context.Context, website string, from, to time.Time) []Marker {
	out := []Marker{}
	if rows, err := s.St.WaveEvents(ctx, website, from.UnixMilli(), to.UnixMilli(), 100); err == nil {
		for _, e := range rows {
			if e.Site != website {
				continue
			}
			m := Marker{T: ts(e.Time), Kind: "wave_ended"}
			if e.Type == events.DistributedDetected {
				m.Kind = "wave_detected"
			}
			out = append(out, m)
		}
	}
	bin := max(to.Sub(from)/markerBudget, time.Second)
	if bins, err := s.St.IncidentBins(ctx, website, from, to, bin); err == nil {
		for _, b := range bins {
			m := Marker{T: ts(b.Last), Kind: "incident"}
			if b.N > 1 {
				m.T, m.Until, m.Count = ts(b.Start), ts(b.End), b.N
			}
			if incidentRe.MatchString(b.Incident) {
				m.Incident = b.Incident
			}
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b Marker) int { return strings.Compare(a.T, b.T) })
	return out
}

// listEntries escapes the rows of a top list: keys of a path may be long,
// every other key is cut at 256 characters.
func listEntries(items []cm.TopEntry, by string) []ListEntry {
	maxKey := 256
	if by == "path" {
		maxKey = contractapi.MaxPath
	}
	out := make([]ListEntry, 0, len(items))
	for _, e := range items {
		out = append(out, ListEntry{Key: text(e.Key, maxKey), Requests: e.Requests, Stopped: e.Stopped, WouldBlock: e.WouldBlock, Error: e.Error})
	}
	return out
}
