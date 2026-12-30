package stored_events

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// EventAddress is the stored address of one event.
type EventAddress struct {
	EventID string
	IP      string
}

// RecentAddresses returns the addresses of the newest limit events that still
// hold one in full, newest first (FEAT-13: a pseudonym names an address only by
// comparison, it cannot be reversed).
func RecentAddresses(ctx context.Context, db *store.Store, limit int) ([]EventAddress, error) {
	if !hasTables(db) {
		return nil, nil
	}
	rows, err := db.Querier(ctx).QueryContext(ctx, "SELECT id, ip FROM events WHERE ip != '' AND ip_truncated = 0 ORDER BY seq DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventAddress
	for rows.Next() {
		var a EventAddress
		if err := rows.Scan(&a.EventID, &a.IP); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EventsByIP returns all events of one address, oldest first (privacy export).
func EventsByIP(ctx context.Context, db *store.Store, ip string, limit int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	rows, err := db.Querier(ctx).QueryContext(ctx, "SELECT "+eventCols+" FROM events WHERE ip_key = ? ORDER BY seq ASC LIMIT ?", clientip.KeyOf(ip), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EventRow
	for rows.Next() {
		r, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SitesOfIP lists the websites the address's events touched in [from, to)
// (index events_ip_site), at most max distinct ids, and how many there are.
func SitesOfIP(ctx context.Context, db *store.Store, ip string, from, to time.Time, max int) ([]string, int, error) {
	if !hasTables(db) {
		return nil, 0, nil
	}
	k := clientip.KeyOf(ip)
	if k == "" {
		return nil, 0, nil
	}
	// Skip-scan over the distinct websites of the address (index
	// events_ip_site), then one seek per website for an event in the range
	// (FEAT-04 fix round 2, re-measurement B 3.3 c: DISTINCT over every event
	// of a busy address made listIncidents take 300-400 ms at 1M events).
	rows, err := db.Querier(ctx).QueryContext(ctx, `WITH RECURSIVE s(site) AS (
  SELECT (SELECT site FROM events INDEXED BY events_ip_site WHERE ip_key = ?1 AND site > '' ORDER BY site LIMIT 1)
  UNION ALL
  SELECT (SELECT site FROM events INDEXED BY events_ip_site WHERE ip_key = ?1 AND site > s.site ORDER BY site LIMIT 1) FROM s WHERE s.site IS NOT NULL
)
SELECT site FROM s WHERE site IS NOT NULL AND EXISTS (
  SELECT 1 FROM events INDEXED BY events_ip_site WHERE ip_key = ?1 AND site = s.site AND time_ms >= ?2 AND time_ms < ?3)`, k, store.Millis(from), store.Millis(to))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []string
	n := 0
	for rows.Next() {
		var site string
		if err := rows.Scan(&site); err != nil {
			return nil, 0, err
		}
		n++
		if len(out) < max {
			out = append(out, site)
		}
	}
	return out, n, rows.Err()
}

// IPSummary is what is stored about one address.
type IPSummary struct {
	Events      int
	Sessions    int
	Incidents   []decisions.Incident
	FirstSeen   time.Time
	LastSeen    time.Time
	Untruncated time.Time // oldest event that still holds the full address
}

// SummarizeIP returns counts for the privacy view.
func SummarizeIP(ctx context.Context, db *store.Store, ip string) (*IPSummary, error) {
	k := clientip.KeyOf(ip)
	if k == "" {
		return nil, errors.New("invalid ip")
	}
	sum := IPSummary{Incidents: []decisions.Incident{}}
	if !hasTables(db) {
		return &sum, nil
	}
	var first, last, oldest sql.NullInt64
	err := db.Querier(ctx).QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT NULLIF(session, '')), MIN(time_ms), MAX(time_ms),
		MIN(CASE WHEN ip_truncated = 0 THEN time_ms END) FROM events WHERE ip_key = ?`, k).Scan(&sum.Events, &sum.Sessions, &first, &last, &oldest)
	if err != nil {
		return nil, err
	}
	sum.FirstSeen, sum.LastSeen, sum.Untruncated = store.FromMillis(first.Int64), store.FromMillis(last.Int64), store.FromMillis(oldest.Int64)
	rows, err := db.Querier(ctx).QueryContext(ctx, "SELECT incident FROM incidents WHERE ip = ? ORDER BY time_ms", ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var inc decisions.Incident
		if err := rows.Scan(&inc); err != nil {
			return nil, err
		}
		sum.Incidents = append(sum.Incidents, inc)
	}
	return &sum, rows.Err()
}

// DeleteResult counts what a privacy deletion removed.
type DeleteResult struct {
	Events, Sessions, Allowlist int
}

// DeleteIP deletes everything stored about one address. With keepIncidents
// the blocked events and incidents stay, with the address truncated. lifts
// are the incidents of the blocks a node of a group holds for the address:
// the erasure ends them for the group, noted in the same transaction
// (LiftIncidents). The node that takes the erasure of another node names none.
func DeleteIP(ctx context.Context, db *store.Store, ip string, keepIncidents bool, truncate func(body []byte, ip string) []byte, lifts ...decisions.Incident) (*DeleteResult, error) {
	if clientip.KeyOf(ip) == "" {
		return nil, errors.New("invalid ip")
	}
	res := &DeleteResult{}
	err := db.InTx(ctx, func(ctx context.Context) (err error) {
		if hasTables(db) {
			if err := deleteEventsOf(ctx, db.Querier(ctx), ip, keepIncidents, truncate, res); err != nil {
				return err
			}
		}
		// Art. 17 always wins over a kept block (FEAT-05 amendment).
		if res.Allowlist, err = db.DeleteDecisionsAbout(ctx, ip); err != nil {
			return err
		}
		return LiftIncidents(ctx, db, time.Now(), lifts...)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// deleteEventsOf deletes the events and the incidents of an address in tx, or shortens the
// address in those that stay.
func deleteEventsOf(ctx context.Context, tx store.Querier, ip string, keepIncidents bool, truncate func(body []byte, ip string) []byte, res *DeleteResult) error {
	k := clientip.KeyOf(ip)
	_ = tx.QueryRowContext(ctx, "SELECT COUNT(DISTINCT NULLIF(session, '')) FROM events WHERE ip_key = ?", k).Scan(&res.Sessions)
	cond := "ip_key = ?"
	if keepIncidents {
		cond += " AND incident = ''"
	}
	r, err := tx.ExecContext(ctx, "DELETE FROM events WHERE "+cond, k)
	if err != nil {
		return err
	}
	n, _ := r.RowsAffected()
	res.Events = int(n)
	if !keepIncidents {
		_, err := tx.ExecContext(ctx, "DELETE FROM incidents WHERE ip = ?", ip)
		return err
	}
	a, _ := netip.ParseAddr(ip)
	short := clientip.Truncate(a).String()
	rows, err := tx.QueryContext(ctx, "SELECT seq, body FROM events WHERE ip_key = ?", k)
	if err != nil {
		return err
	}
	type upd struct {
		seq  int64
		body []byte
	}
	var ups []upd
	for rows.Next() {
		var u upd
		if err := rows.Scan(&u.seq, &u.body); err != nil {
			rows.Close()
			return err
		}
		u.body = truncate(u.body, short)
		ups = append(ups, u)
	}
	rows.Close()
	for _, u := range ups {
		if _, err := tx.ExecContext(ctx, "UPDATE events SET ip = ?, ip_key = ?, ip_truncated = 1, session = '', body = ? WHERE seq = ?", short, clientip.KeyOf(short), u.body, u.seq); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, "UPDATE incidents SET ip = ? WHERE ip = ?", short, ip)
	return err
}
