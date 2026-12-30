package stored_events

import (
	"context"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/feature/events/internal/events_tables"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// isAlert mirrors events_tables.AlertCondition for the rows InsertEvents writes.
func (e *EventRow) isAlert() bool {
	switch e.Type {
	case "schild.request.blocked.v1", "schild.behaviour.triggered.v1", "schild.ratelimit.exceeded.v1":
		return true
	case "schild.request.evaluated.v1":
		return e.Outcome == "would_block"
	}
	return false
}

// AlertFilter selects the detection events of "Letzte Alarme" (FEAT-04). At
// most one of Path, Country, ASN, Rule and NetClass is set (the API takes
// one filter); each has its own index.
type AlertFilter struct {
	Site     string
	From, To time.Time
	Path     string // prefix
	Country  string
	ASN      *uint32
	Rule     string
	NetClass netclass.Class
}

// AlertEvents returns the newest detection events of one website: WAF
// blocks and would-blocks, behaviour hits and rate-limit records, newest
// first, at most max. Every filter reads an index of the alert events in
// time order (no scan of other events, no LIKE over the rows).
func AlertEvents(ctx context.Context, db *store.Store, f AlertFilter, max int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	q, args := f.query(max)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EventRow
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (f AlertFilter) query(max int) (string, []any) {
	var q string
	var args []any
	timeCond := func(col string) string {
		var w []string
		if !f.From.IsZero() {
			w, args = append(w, col+" >= ?"), append(args, store.Millis(f.From))
		}
		if !f.To.IsZero() {
			w, args = append(w, col+" <= ?"), append(args, store.Millis(f.To))
		}
		if len(w) == 0 {
			return ""
		}
		return " AND " + strings.Join(w, " AND ")
	}
	if f.Rule != "" {
		args = append(args, f.Rule, f.Site)
		cond := timeCond("r.time_ms")
		q = `SELECT ` + prefixCols("e.") + ` FROM event_rules r JOIN events e ON e.seq = r.seq WHERE r.rule = ? AND r.site = ?` + cond +
			` ORDER BY r.time_ms DESC, r.seq DESC LIMIT ?`
	} else {
		w := []string{"site = ?"}
		args = append(args, f.Site)
		// Without statistics SQLite prefers the (site, time) index and
		// filters afterwards; INDEXED BY names the index of the filter.
		index := "events_alert"
		switch {
		case f.Country != "":
			w, args, index = append(w, "country = ?"), append(args, f.Country), "events_alert_country"
		case f.ASN != nil:
			w, args, index = append(w, "asn = ?"), append(args, *f.ASN), "events_alert_asn"
		case !f.NetClass.IsZero():
			w, args, index = append(w, events_tables.NetClassExpression+" = ?"), append(args, f.NetClass), "events_alert_net"
		case f.Path != "":
			// A range on the path (the index), not LIKE.
			w, args, index = append(w, "path >= ? AND path < ?"), append(args, f.Path, f.Path+"\xff"), "events_alert_path"
		}
		// The newest seqs first from the index alone, then the rows: a
		// frequent path prefix matches many paths, so its rows are sorted
		// by time; sorting the index entries and reading only the rows of
		// the page keeps that cheap (FEAT-04 fix round 2, re-measurement B
		// 3.3 c: path:/search p95 1045 ms, every matching body was read).
		q = `SELECT ` + eventCols + ` FROM events WHERE seq IN (SELECT seq FROM events INDEXED BY ` + index + ` WHERE ` + strings.Join(w, " AND ") + timeCond("time_ms") + ` AND ` + events_tables.AlertCondition +
			` ORDER BY time_ms DESC, seq DESC LIMIT ?) ORDER BY time_ms DESC, seq DESC`
	}
	args = append(args, max)
	return q, args
}

// WaveEvents returns the wave events (distributed.detected and .ended) of
// one website in [from, to] (ms), oldest first, at most max (partial
// index events_wave).
func WaveEvents(ctx context.Context, db *store.Store, site string, from, to int64, max int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	rows, err := db.Querier(ctx).QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE site = ? AND time_ms >= ? AND time_ms <= ? AND `+events_tables.WaveCondition+
		` ORDER BY time_ms, seq LIMIT ?`, site, from, to, max)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EventRow
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func prefixCols(p string) string {
	cols := strings.Split(eventCols, ", ")
	for i := range cols {
		cols[i] = p + cols[i]
	}
	return strings.Join(cols, ", ")
}
