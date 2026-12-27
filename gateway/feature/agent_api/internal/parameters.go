package internal

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

func writeInvalidParameter(w http.ResponseWriter, param, detail string) {
	writeProblem(w, http.StatusBadRequest, "invalid", param+": "+detail)
}

// parseTimeRange reads the required from and to of a list operation.
func parseTimeRange(w http.ResponseWriter, r *http.Request, maxSpan time.Duration) (from, to time.Time, ok bool) {
	q := r.URL.Query()
	var err error
	if from, err = time.Parse(time.RFC3339, q.Get("from")); err != nil {
		writeInvalidParameter(w, "from", "required RFC 3339 time")
		return
	}
	if to, err = time.Parse(time.RFC3339, q.Get("to")); err != nil {
		writeInvalidParameter(w, "to", "required RFC 3339 time")
		return
	}
	if !from.Before(to) || to.Sub(from) > maxSpan {
		writeProblem(w, http.StatusBadRequest, "invalid", fmt.Sprintf("to - from must be positive and at most %s", maxSpan))
		return
	}
	return from, to, true
}

func parseLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > contractapi.MaxRows {
		writeInvalidParameter(w, "limit", "1 to 200")
		return 0, false
	}
	return n, true
}

// parseCursor reads "<ms>_<seq or id>".
func parseCursor(c string) (int64, string, error) {
	if c == "" {
		return 0, "", nil
	}
	a, b, ok := strings.Cut(c, "_")
	n, err := strconv.ParseInt(a, 10, 64)
	if !ok || err != nil || n <= 0 || len(c) > 256 {
		return 0, "", errors.New("bad cursor")
	}
	return n, b, nil
}

// parseAddress reads the ip filter; ok false: answered with 400.
func parseAddress(w http.ResponseWriter, r *http.Request) (a netip.Addr, ok bool) {
	v := r.URL.Query().Get("ip")
	if v == "" {
		return a, true
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		writeInvalidParameter(w, "ip", "an IPv4 or IPv6 address")
		return a, false
	}
	return a.Unmap().WithZone(""), true
}

// parseWebsite reads the site filter (v0.5, FEAT-04): a website id of this
// gateway; anything else is 400 invalid.
func (s *AgentAPIService) parseWebsite(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.URL.Query().Get("site")
	if v == "" {
		return "", true
	}
	if s.runningWebsites == nil || len(v) > 253 {
		writeInvalidParameter(w, "site", "unknown site")
		return "", false
	}
	if _, ok := s.runningWebsites().Website(v); !ok {
		writeInvalidParameter(w, "site", "unknown site")
		return "", false
	}
	return v, true
}
