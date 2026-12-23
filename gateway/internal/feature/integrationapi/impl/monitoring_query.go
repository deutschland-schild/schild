package impl

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

var rangePattern = regexp.MustCompile(`^([1-9][0-9]{0,2})(h|d)$`)

// maxRange is the longest range of a report: what the rings keep at most.
const maxRange = 90 * 24 * time.Hour

// filterDims are the dimensions a report may be filtered by: a closed list
// without the client address and without the website.
var filterDims = []string{"path", "country", "asn", "net_class", "ua_class", "method", "status_class", "referrer", "browser", "os", "device", "bot_category", "rule", "user_agent"}

// parseRange reads range (e.g. 24h, 7d; default 24h) or from and to (RFC 3339).
// The end is cut to now and the start to the website's data_from.
func (s *IntegrationAPIService) parseRange(w http.ResponseWriter, r *http.Request, now time.Time) (from, to time.Time, clamped bool, ok bool) {
	q := r.URL.Query()
	rg, f, t := q.Get("range"), q.Get("from"), q.Get("to")
	switch {
	case rg != "" && (f != "" || t != ""):
		writeInvalidParameter(w, "range", "name range, or from and to, not both")
		return
	case f != "" || t != "":
		var err error
		if from, err = time.Parse(time.RFC3339, f); err != nil {
			writeInvalidParameter(w, "from", "RFC 3339 time, with to")
			return
		}
		if to, err = time.Parse(time.RFC3339, t); err != nil {
			writeInvalidParameter(w, "to", "RFC 3339 time, with from")
			return
		}
		from, to = from.UTC(), to.UTC()
	default:
		if rg == "" {
			rg = "24h"
		}
		m := rangePattern.FindStringSubmatch(rg)
		if m == nil {
			writeInvalidParameter(w, "range", "a number of hours or days, e.g. 24h, 7d, 30d")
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
		writeInvalidParameter(w, "range", "the range is positive and at most 90 days")
		return
	}
	if df := s.dataFrom(r.Context(), callerOf(r).session.Website); from.Before(df) {
		from, clamped = df, true
		if !from.Before(to) {
			writeInvalidParameter(w, "range", "the range ends before the data of this website begins (data_from of getWebsite)")
			return
		}
	}
	return from, to, clamped, true
}

// rangeDuration is the length of a range query value ("24h", "7d") as the
// rangePattern found it.
func rangeDuration(m []string) time.Duration {
	n, _ := strconv.Atoi(m[1])
	d := time.Duration(n) * time.Hour
	if m[2] == "d" {
		d *= 24
	}
	return d
}

func (s *IntegrationAPIService) parseFilters(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	fs := r.URL.Query()["filter"]
	if len(fs) > 2 {
		writeInvalidParameter(w, "filter", "at most 2 filters")
		return nil, false
	}
	for _, f := range fs {
		d, v, ok := strings.Cut(f, ":")
		if !ok || v == "" || len(v) > 512 || !slices.Contains(filterDims, d) {
			writeInvalidParameter(w, "filter", "dimension:value, dimension one of "+strings.Join(filterDims, ", "))
			return nil, false
		}
	}
	return fs, true
}

// monitoringNumbers is the history of every gateway of the group, nil without the module
// schild.monitoring and while monitoring.enabled is false.
func (s *IntegrationAPIService) monitoringNumbers() monitoring.NodeView {
	m, ok, _ := modules.Find[monitoring.Monitoring](s.core.Services()) // two are refused with their config
	if !ok {
		return nil
	}
	n := m.Numbers()
	if n == nil {
		return nil
	}
	return n.Group()
}

func (s *IntegrationAPIService) refuseWithoutMonitoring(w http.ResponseWriter) bool {
	if s.monitoringNumbers() == nil {
		writeProblem(w, http.StatusConflict, "monitoring_off", "This gateway keeps no numbers (monitoring.enabled: false).")
		return true
	}
	return false
}

func (s *IntegrationAPIService) writeQueryProblem(w http.ResponseWriter, err error) {
	var inv *monitoring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		writeInvalidParameter(w, inv.Param, inv.Msg)
	case errors.Is(err, cm.ErrTooManyPoints):
		writeInvalidParameter(w, "range", "too many points for this range")
	case errors.Is(err, monitoring.ErrFilterUnavailable):
		writeProblem(w, http.StatusConflict, "filter_unavailable", "This filter is answered from the single requests of the last 48 hours only. Choose a shorter range or drop a filter.")
	case errors.Is(err, monitoring.ErrRingBusy):
		w.Header().Set("Retry-After", "2")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Another query of the single requests is running. Try again in a moment.")
	default:
		if s.log != nil {
			s.log.Warn("integration API: query failed", "err", err)
		}
		writeProblem(w, http.StatusInternalServerError, "internal", "")
	}
}
