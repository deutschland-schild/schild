package monitoring

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/contract/websites"
)

// NodeView is the stored history of the nodes it was asked for: the whole
// group, this gateway alone, or one other member. A site is the id of a
// website, "" for all of them; filters are `dimension:value`. An error is an
// *ErrInvalid or one of the errors of this package when the caller asked for
// something the history cannot answer.
type NodeView interface {
	// Now is the last minute, Realtime a website over the last 30.
	Now(site string, now time.Time) (MonitoringNow, error)
	Realtime(site string, now time.Time) (websites.Realtime, error)

	Series(q SeriesQuery, now time.Time) (cm.SeriesResult, error)
	// Breakdown splits the requests of [from, to) by a dimension and names the
	// first top values.
	Breakdown(by string, from, to time.Time, site string, filters []string, top int, now time.Time) (TrafficBreakdown, error)
	// Kpis is the row of figures above the charts of a website. KpisSource
	// names where they come from.
	Kpis(site string, from, to time.Time, filters []string, now time.Time) (websites.KpiSet, error)
	KpisSource(filters []string, from, to, now time.Time) string
	// TotalsCovered sums the counters of [from, to) and says how much of it was
	// counted. nil: no numbers for the website.
	TotalsCovered(site string, from, to, now time.Time) (*cm.TrafficCounters, Coverage, error)
	// Strip is the course of the requests around an event.
	Strip(site string, from, to time.Time) []cr.StripPoint

	// Scope says which nodes of a group the numbers of [from, to) cover, nil on
	// a single gateway.
	Scope(from, to, now time.Time) *cm.ClusterScope
}

// ErrUnknownSite: the site filter names no site of this gateway.
var ErrUnknownSite = errors.New("unknown site")

// SeriesQuery is one queryMetricSeries call.
type SeriesQuery struct {
	Metrics    []string
	From, To   time.Time
	Resolution string
	Site       string
	Object     string
	// Filters are `dimension:value` (FEAT-04; one is answered from top lists).
	Filters []string
}

// ErrInvalid wraps a query problem (400 invalid, detail = message).
type ErrInvalid struct {
	Param, Msg string
}

func (e *ErrInvalid) Error() string { return e.Msg }

// ErrRingBusy: the request ring is busy with another query (429).
var ErrRingBusy = errors.New("request ring busy")

// ErrFilterUnavailable: the filter combination needs the request ring
// (FEAT-11), which this gateway does not keep (409 filter_unavailable, FEAT-04).
var ErrFilterUnavailable = errors.New("filter unavailable")

// Filter is one parsed `dimension:value` (FEAT-04 click to filter).
type Filter struct {
	Dim, Value string
}

// ParseFilters parses the filter parameters (at most 4).
func ParseFilters(raw []string) ([]Filter, error) {
	if len(raw) > 4 {
		return nil, &ErrInvalid{Param: "filter", Msg: "at most 4 filters"}
	}
	var out []Filter
	for _, r := range raw {
		d, v, ok := strings.Cut(r, ":")
		if !ok || v == "" || len(v) > 512 {
			return nil, &ErrInvalid{Param: "filter", Msg: "dimension:value expected"}
		}
		known := false
		for _, x := range cm.Dimensions {
			known = known || (x == d && d != "site")
		}
		for _, x := range cm.RingFilterDimensions {
			known = known || x == d
		}
		if !known {
			return nil, &ErrInvalid{Param: "filter", Msg: "unknown dimension " + d}
		}
		for _, c := range v {
			if c < 0x20 || c == 0x7f {
				return nil, &ErrInvalid{Param: "filter", Msg: "control character in value"}
			}
		}
		switch d {
		case "ip":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, &ErrInvalid{Param: "filter", Msg: "ip: address expected"}
			}
			v = a.Unmap().WithZone("").String()
		case "user_agent":
			v = strings.ToLower(v)
		}
		out = append(out, Filter{d, v})
	}
	return out, nil
}
