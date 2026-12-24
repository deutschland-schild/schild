package impl

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/host_sampler"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// HTTP handlers of the seven monitoring operations. The dashboard (session
// auth, /api/v0) and the agent API (bearer token, /agent/v0) register the
// same handlers under their prefix; authentication is the caller's.

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeInvalid(w http.ResponseWriter, param, detail string) {
	problem.Write(w, http.StatusBadRequest, "invalid", detail, problem.FieldError{Pointer: "#/query/" + param, Detail: detail})
}

func (m *Monitor) writeQueryError(w http.ResponseWriter, err error) {
	var inv *monitoring.ErrInvalid
	switch {
	case errors.As(err, &inv):
		writeInvalid(w, inv.Param, inv.Msg)
	case errors.Is(err, cm.ErrTooManyPoints):
		problem.Write(w, http.StatusBadRequest, "too_many_points", "More than 1000 points: choose a coarser resolution or a shorter range.", problem.FieldError{Pointer: "#/query/resolution", Detail: "more than 1000 points"})
	case errors.Is(err, monitoring.ErrUnknownSite):
		writeInvalid(w, "site", "unknown site")
	case errors.Is(err, monitoring.ErrFilterUnavailable):
		problem.Write(w, http.StatusConflict, "filter_unavailable", m.FilterUnavailableText(),
			problem.FieldError{Pointer: "#/query/filter", Detail: "needs the request ring"})
	case errors.Is(err, monitoring.ErrRingBusy):
		problem.Write(w, http.StatusTooManyRequests, "rate_limited", "Eine andere Abfrage der Einzelanfragen läuft gerade. Versuch es gleich noch einmal.")
	default:
		ratelog.Warn(m.log, "monitoring query failed", "err", err)
		problem.Write(w, http.StatusInternalServerError, "internal", "")
	}
}

// FilterUnavailableText explains a 409 filter_unavailable (German, du).
func (m *Monitor) FilterUnavailableText() string {
	if m.cfg.RequestRing == nil {
		return "Diese Filter-Kombination braucht die Einzelanfragen, und die hebt dieser Server nicht auf (Anfrage-Speicher aus)."
	}
	return "Diese Filter-Kombination geht nur mit den Einzelanfragen der letzten 48 Stunden. Wähl einen kürzeren Zeitraum oder nimm einen Filter weg."
}

func parseTime(w http.ResponseWriter, r *http.Request, name string, def time.Time) (time.Time, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		writeInvalid(w, name, "RFC 3339 time expected")
		return time.Time{}, false
	}
	return t.UTC(), true
}

func (m *Monitor) ServeRoutes(handle func(pattern string, h http.HandlerFunc), prefix string) {
	g := func(path string, h func(http.ResponseWriter, *http.Request, time.Time)) {
		handle("GET "+prefix+path, func(w http.ResponseWriter, r *http.Request) {
			h(w, r, time.Now().UTC())
		})
	}
	g("/monitoring/now", m.serveNow)
	g("/monitoring/stream", m.serveStream)
	g("/monitoring/series", m.serveSeries)
	g("/monitoring/traffic/breakdown", m.serveBreakdown)
	g("/monitoring/server", m.serveServer)
	g("/monitoring/catalogue", m.serveCatalogue)
	g("/monitoring/buckets", m.serveBuckets)
}

func (m *Monitor) serveNow(w http.ResponseWriter, r *http.Request, now time.Time) {
	v, err := m.Nodes(r.URL.Query().Get("node"))
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	out, err := v.Now(r.URL.Query().Get("site"), now)
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	writeJSON(w, out)
}

func (m *Monitor) serveServer(w http.ResponseWriter, _ *http.Request, now time.Time) {
	writeJSON(w, m.Snapshot(now))
}

func (m *Monitor) serveCatalogue(w http.ResponseWriter, _ *http.Request, now time.Time) {
	writeJSON(w, m.catalogue(now))
}

func (m *Monitor) serveSeries(w http.ResponseWriter, r *http.Request, now time.Time) {
	q := r.URL.Query()
	to, ok := parseTime(w, r, "to", now)
	if !ok {
		return
	}
	from, ok := parseTime(w, r, "from", to.Add(-time.Hour))
	if !ok {
		return
	}
	res := q.Get("resolution")
	if res != "" && res != "auto" && res != "10s" && res != "1m" && res != "10m" {
		writeInvalid(w, "resolution", "auto, 10s, 1m or 10m")
		return
	}
	obj := q.Get("object")
	if obj != "" && !host_sampler.ValidObject(obj) {
		writeInvalid(w, "object", "mount, device or interface name")
		return
	}
	v, err := m.Nodes(q.Get("node"))
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	out, err := v.Series(monitoring.SeriesQuery{Metrics: q["metric"], From: from, To: to, Resolution: res, Site: q.Get("site"), Object: obj, Filters: q["filter"]}, now)
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	out.Cluster = v.Scope(from, to, now)
	writeJSON(w, out)
}

func (m *Monitor) serveBreakdown(w http.ResponseWriter, r *http.Request, now time.Time) {
	q := r.URL.Query()
	to, ok := parseTime(w, r, "to", now)
	if !ok {
		return
	}
	from, ok := parseTime(w, r, "from", to.Add(-time.Hour))
	if !ok {
		return
	}
	top := 20
	if v := q.Get("top"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeInvalid(w, "top", "1 to 100")
			return
		}
		top = n
	}
	v, err := m.Nodes(q.Get("node"))
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	out, err := v.Breakdown(q.Get("by"), from, to, q.Get("site"), q["filter"], top, now)
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	out.Cluster = v.Scope(from, to, now)
	writeJSON(w, out)
}

func (m *Monitor) serveBuckets(w http.ResponseWriter, r *http.Request, now time.Time) {
	q := r.URL.Query()
	from, ok := parseTime(w, r, "from", time.Time{})
	if !ok {
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			writeInvalid(w, "limit", "1 to 500")
			return
		}
		limit = n
	}
	out, err := m.Buckets(q.Get("resolution"), from, q.Get("cursor"), limit, now)
	if err != nil {
		m.writeQueryError(w, err)
		return
	}
	writeJSON(w, out)
}

// KeepAlive of the tick stream.
const streamKeepAlive = 15 * time.Second

func (m *Monitor) serveStream(w http.ResponseWriter, r *http.Request, _ time.Time) {
	if err := m.checkSite(r.URL.Query().Get("site")); err != nil {
		writeInvalid(w, "site", "unknown site")
		return
	}
	var last int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || len(v) > 12 {
			problem.Write(w, http.StatusBadRequest, "invalid", "Last-Event-ID: Unix second expected")
			return
		}
		last = n
	}
	ch, replay, cancel, ok := m.Subscribe(last)
	if !ok {
		w.Header().Set("Retry-After", "10")
		problem.Write(w, http.StatusTooManyRequests, "rate_limited", "At most 16 live subscribers.")
		return
	}
	defer cancel()
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(data []byte) bool {
		if _, err := w.Write([]byte("id: " + tickID(data) + "\nevent: tick\ndata: ")); err != nil {
			return false
		}
		if _, err := w.Write(data); err != nil {
			return false
		}
		if _, err := w.Write([]byte("\n\n")); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	_, _ = w.Write([]byte("retry: 3000\n\n"))
	for _, d := range replay {
		if !send(d) {
			return
		}
	}
	_ = rc.Flush()
	ka := time.NewTicker(streamKeepAlive)
	defer ka.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case d := <-ch:
			if !send(d) {
				return
			}
		case <-ka.C:
			if _, err := w.Write([]byte(": keep-alive\n\n")); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
