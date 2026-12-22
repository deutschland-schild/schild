package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// The answers of this package are types of this API with a closed list of
// fields. No type of the dashboard or the agent API is served: those name
// nodes, servers and the websites a client touched besides this one.

// text escapes text an attacker or a customer wrote (contractapi.Sanitize).
func text(s string, max int) string { return contractapi.Sanitize(s, max) }

func invalid(w http.ResponseWriter, param, detail string) {
	Problem(w, http.StatusBadRequest, "invalid", param+": "+detail)
}

// DataFromKey is the store row with the time from which a website's data is
// answered, per website id: a host that moved to another customer does not
// show the events of the one before. Set on the host (`schild portal
// data-from`).
const DataFromKey = "integration_data_from_v1"

// dataFrom returns the earliest time this API answers for a website; the
// zero time for no bound.
func (s *Server) dataFrom(ctx context.Context, website string) time.Time {
	raw, err := s.St.Get(ctx, DataFromKey)
	if err != nil {
		return time.Time{}
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return time.Time{}
	}
	t, _ := time.Parse("2006-01-02T15:04:05Z", m[website])
	return t
}

// ---------------------------------------------------------------- ranges

var rangeRe = regexp.MustCompile(`^([1-9][0-9]{0,2})(h|d)$`)

// maxRange is the longest range of a report: what the rings keep at most.
const maxRange = 90 * 24 * time.Hour

// span reads range (e.g. 24h, 7d; default 24h) or from and to (RFC 3339).
// The end is cut to now and the start to the website's data_from.
func (s *Server) span(w http.ResponseWriter, r *http.Request, now time.Time) (from, to time.Time, clamped bool, ok bool) {
	q := r.URL.Query()
	rg, f, t := q.Get("range"), q.Get("from"), q.Get("to")
	switch {
	case rg != "" && (f != "" || t != ""):
		invalid(w, "range", "name range, or from and to, not both")
		return
	case f != "" || t != "":
		var err error
		if from, err = time.Parse(time.RFC3339, f); err != nil {
			invalid(w, "from", "RFC 3339 time, with to")
			return
		}
		if to, err = time.Parse(time.RFC3339, t); err != nil {
			invalid(w, "to", "RFC 3339 time, with from")
			return
		}
		from, to = from.UTC(), to.UTC()
	default:
		if rg == "" {
			rg = "24h"
		}
		m := rangeRe.FindStringSubmatch(rg)
		if m == nil {
			invalid(w, "range", "a number of hours or days, e.g. 24h, 7d, 30d")
			return
		}
		d := rangeDuration(m)
		to = now
		from = to.Add(-d)
	}
	if to.After(now) {
		to = now
	}
	if !from.Before(to) || to.Sub(from) > maxRange {
		invalid(w, "range", "the range is positive and at most 90 days")
		return
	}
	if df := s.dataFrom(r.Context(), callerOf(r).session.Website); from.Before(df) {
		from, clamped = df, true
		if !from.Before(to) {
			invalid(w, "range", "the range ends before the data of this website begins (data_from of getWebsite)")
			return
		}
	}
	return from, to, clamped, true
}

// rangeDuration is the length of a range query value ("24h", "7d") as the
// regexp of rangeRe found it.
func rangeDuration(m []string) time.Duration {
	n, _ := strconv.Atoi(m[1])
	d := time.Duration(n) * time.Hour
	if m[2] == "d" {
		d *= 24
	}
	return d
}

// filterDims are the dimensions a report may be filtered by: a closed list
// without the client address and without the website.
var filterDims = []string{"path", "country", "asn", "net_class", "ua_class", "method", "status_class", "referrer", "browser", "os", "device", "bot_category", "rule", "user_agent"}

// breakdownDims are the lists of getBreakdown: the same list.
var breakdownDims = filterDims

// reportDims are the top lists a report carries.
var reportDims = []string{"path", "country", "status_class", "referrer", "browser", "os", "device", "ua_class", "bot_category", "rule"}

func (s *Server) filters(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	fs := r.URL.Query()["filter"]
	if len(fs) > 2 {
		invalid(w, "filter", "at most 2 filters")
		return nil, false
	}
	for _, f := range fs {
		d, v, ok := strings.Cut(f, ":")
		if !ok || v == "" || len(v) > 512 || !slices.Contains(filterDims, d) {
			invalid(w, "filter", "dimension:value, dimension one of "+strings.Join(filterDims, ", "))
			return nil, false
		}
	}
	return fs, true
}

// numbers is the history of every gateway of the group, nil without the module
// schild.monitoring and while monitoring.enabled is false.
func (s *Server) numbers() monitoring.NodeView {
	m, ok, _ := modules.Find[modules.Monitoring](s.core) // two are refused with their config
	if !ok {
		return nil
	}
	n := m.Numbers()
	if n == nil {
		return nil
	}
	return n.Group()
}

func (s *Server) monitoringOff(w http.ResponseWriter) bool {
	if s.numbers() == nil {
		Problem(w, http.StatusConflict, "monitoring_off", "This gateway keeps no numbers (monitoring.enabled: false).")
		return true
	}
	return false
}

func (s *Server) queryFailed(w http.ResponseWriter, err error) {
	var inv *monitoring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		invalid(w, inv.Param, inv.Msg)
	case errors.Is(err, cm.ErrTooManyPoints):
		invalid(w, "range", "too many points for this range")
	case errors.Is(err, monitoring.ErrFilterUnavailable):
		Problem(w, http.StatusConflict, "filter_unavailable", "This filter is answered from the single requests of the last 48 hours only. Choose a shorter range or drop a filter.")
	case errors.Is(err, monitoring.ErrRingBusy):
		w.Header().Set("Retry-After", "2")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Another query of the single requests is running. Try again in a moment.")
	default:
		if s.Log != nil {
			s.Log.Warn("integration API: query failed", "err", err)
		}
		Problem(w, http.StatusInternalServerError, "internal", "")
	}
}
