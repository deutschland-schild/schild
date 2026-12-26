package stored_events

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// Incident is a blocked request with its incident number.
type Incident struct {
	Incident       decisions.Incident
	EventID        string
	Time           time.Time
	IP             string
	Status         string // blocked | unblocked
	Reason         string
	Sources        decisions.Sources
	UnblockedAt    time.Time
	AllowlistEntry string
	// Site is the website of the incident's request (v0.5, FEAT-04); Host is
	// its Host header, only used to resolve Site before the insert.
	Site string
	Host string
	// Count, FirstSeen and LastSeen describe an aggregated incident (v0.5,
	// ADR-0011): WAF and request-limit blocks of one client, rule key and UTC
	// minute share one row. Count 0 on insert means 1; zero times mean Time.
	Count     int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// incidentCols are the columns scanIncident reads.
const incidentCols = `incident, event_id, time_ms, ip, status, reason, sources, unblocked_ms, allowlist_entry, site, count, first_ms, last_ms`

func scanIncident(sc interface{ Scan(...any) error }) (*Incident, error) {
	var in Incident
	var t, u, first, last int64
	if err := sc.Scan(&in.Incident, &in.EventID, &t, &in.IP, &in.Status, &in.Reason, &in.Sources, &u, &in.AllowlistEntry, &in.Site,
		&in.Count, &first, &last); err != nil {
		return nil, err
	}
	in.Time, in.UnblockedAt = store.FromMillis(t), store.FromMillis(u)
	in.FirstSeen, in.LastSeen = store.FromMillis(first), store.FromMillis(last)
	return &in, nil
}

// InsertIncident stores a new incident.
func InsertIncident(ctx context.Context, db *store.Store, in *Incident) error {
	if !hasTables(db) {
		return nil
	}
	n, first, last := in.Count, in.FirstSeen, in.LastSeen
	if n < 1 {
		n = 1
	}
	if first.IsZero() {
		first = in.Time
	}
	if last.IsZero() {
		last = in.Time
	}
	_, err := db.Querier(ctx).ExecContext(ctx, `INSERT OR IGNORE INTO incidents(incident, event_id, time_ms, ip, status, reason, sources, site, count, first_ms, last_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, in.Incident, in.EventID, store.Millis(in.Time), in.IP, in.Status, in.Reason, in.Sources, in.Site,
		n, store.Millis(first), store.Millis(last))
	if err == nil {
		db.NoteWritten(ctx, in.bytes())
	}
	return err
}

// IncidentHits are further requests of an aggregated incident (ADR-0011): Count
// requests between FirstMS and LastMS (unix ms).
type IncidentHits struct {
	Incident decisions.Incident
	Count    int64
	FirstMS  int64
	LastMS   int64
}

// incidentHitBytes is what one aggregated hit counts for the size cap:
// three integer columns rewritten.
const incidentHitBytes = 24

// AddIncidentHits adds the hits to their incidents in one transaction (the
// gate batches them, so a flood costs one write per flush, not one per
// request). It returns the hits whose incident row does not exist (yet):
// the caller may retry them after the pending inserts.
func AddIncidentHits(ctx context.Context, db *store.Store, hits []IncidentHits) (missing []IncidentHits, err error) {
	if !hasTables(db) {
		return nil, nil
	}
	if len(hits) == 0 {
		return nil, nil
	}
	err = db.InTx(ctx, func(ctx context.Context) error {
		update, err := db.Querier(ctx).PrepareContext(ctx, `UPDATE incidents SET count = count + ?,
		first_ms = CASE WHEN first_ms = 0 OR ? < first_ms THEN ? ELSE first_ms END,
		last_ms = CASE WHEN ? > last_ms THEN ? ELSE last_ms END WHERE incident = ?`)
		if err != nil {
			return err
		}
		defer update.Close()
		for _, h := range hits {
			r, err := update.ExecContext(ctx, h.Count, h.FirstMS, h.FirstMS, h.LastMS, h.LastMS, h.Incident)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 0 {
				missing = append(missing, h)
			}
		}
		// An update rewrites the row in place; it still costs WAL and page
		// churn, so it counts towards the next size-cap pass (ADR-0011).
		db.NoteWritten(ctx, int64(len(hits)-len(missing))*incidentHitBytes)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return missing, nil
}

// GetIncident loads an incident.
func GetIncident(ctx context.Context, db *store.Store, id decisions.Incident) (*Incident, error) {
	if !hasTables(db) {
		return nil, store.ErrNotFound
	}
	in, err := scanIncident(db.Querier(ctx).QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE incident = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return in, nil
}

// MarkUnblocked records the unblock decision.
func MarkUnblocked(ctx context.Context, db *store.Store, id decisions.Incident, at time.Time, allowEntry string) error {
	if !hasTables(db) {
		return store.ErrNotFound
	}
	r, err := db.Querier(ctx).ExecContext(ctx, `UPDATE incidents SET status = 'unblocked', unblocked_ms = ?, allowlist_entry = ? WHERE incident = ? AND status = 'blocked'`,
		store.Millis(at), allowEntry, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	db.NoteWritten(ctx, 0)
	return nil
}

// setUnblockRefs adds the allowlist entry of an operator unblock to an
// incident that the block's early end already marked unblocked (Sink.Ended
// of the behaviour engine, FEAT-04 fix round 2). Only an empty reference is
// filled; store.ErrNotFound when it was not empty.
func setUnblockRefs(ctx context.Context, db *store.Store, id decisions.Incident, allowEntry string) error {
	if !hasTables(db) {
		return store.ErrNotFound
	}
	r, err := db.Querier(ctx).ExecContext(ctx, `UPDATE incidents SET allowlist_entry = ? WHERE incident = ? AND status = 'unblocked' AND allowlist_entry = ''`,
		allowEntry, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// IncidentFilter narrows IncidentsInRange.
type IncidentFilter struct {
	Site   string
	Status string // blocked | unblocked
}

// CountIncidents counts incidents with time in [from, to) (of one website).
func CountIncidents(ctx context.Context, db *store.Store, from, to time.Time, site string) (int64, error) {
	if !hasTables(db) {
		return 0, nil
	}
	q := `SELECT COUNT(*) FROM incidents WHERE time_ms >= ? AND time_ms < ?`
	args := []any{store.Millis(from), store.Millis(to)}
	if site != "" {
		q += ` AND site = ?`
		args = append(args, site)
	}
	var n int64
	err := db.Querier(ctx).QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// IncidentsBetween lists incidents with time in [from, to), oldest first,
// at most max (annotations; index incidents_time or incidents_site).
func IncidentsBetween(ctx context.Context, db *store.Store, from, to time.Time, site string, max int) ([]*Incident, error) {
	if !hasTables(db) {
		return nil, nil
	}
	q := `SELECT ` + incidentCols + ` FROM incidents WHERE time_ms >= ? AND time_ms < ?`
	args := []any{store.Millis(from), store.Millis(to)}
	if site != "" {
		q += ` AND site = ?`
		args = append(args, site)
	}
	q += ` ORDER BY time_ms LIMIT ?`
	args = append(args, max)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Incident
	for rows.Next() {
		in, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// IncidentBin is one bin of N incidents of one website: Start and End
// are the bin bounds (End clipped to the range), Last is the time of the
// newest incident and Incident its number (the only one when N is 1).
type IncidentBin struct {
	Start, End, Last time.Time
	N                int64
	Incident         decisions.Incident
}

// IncidentBins counts the incidents of a website in [from, to) in bins of
// bin length, oldest first (index incidents(site, time_ms)); bins without
// incidents are left out.
func IncidentBins(ctx context.Context, db *store.Store, site string, from, to time.Time, bin time.Duration) ([]IncidentBin, error) {
	if !hasTables(db) {
		return nil, nil
	}
	b := max(bin.Milliseconds(), 1)
	// One max() aggregate: SQLite takes the bare column incident from the
	// row holding the maximum, so Incident is the newest of the bin.
	rows, err := db.Querier(ctx).QueryContext(ctx, `SELECT (time_ms - ?) / ? AS b, COUNT(*), MAX(time_ms), incident FROM incidents
WHERE site = ? AND time_ms >= ? AND time_ms < ? GROUP BY b ORDER BY b`, store.Millis(from), b, site, store.Millis(from), store.Millis(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IncidentBin
	for rows.Next() {
		var k, last int64
		var x IncidentBin
		if err := rows.Scan(&k, &x.N, &last, &x.Incident); err != nil {
			return nil, err
		}
		x.Start = store.FromMillis(store.Millis(from) + k*b)
		x.End = store.FromMillis(min(store.Millis(from)+(k+1)*b, store.Millis(to)))
		x.Last = store.FromMillis(last)
		out = append(out, x)
	}
	return out, rows.Err()
}

// IncidentsInRange reads incidents with time in [from, to) newest first
// after the cursor (beforeMS, beforeID), at most max rows.
func IncidentsInRange(ctx context.Context, db *store.Store, from, to time.Time, f IncidentFilter, beforeMS int64, beforeID decisions.Incident, max int) ([]*Incident, error) {
	if !hasTables(db) {
		return []*Incident{}, nil
	}
	q := `SELECT incident FROM incidents WHERE time_ms >= ? AND time_ms < ?`
	args := []any{store.Millis(from), store.Millis(to)}
	if f.Site != "" {
		q += ` AND site = ?`
		args = append(args, f.Site)
	}
	if f.Status != "" {
		q += ` AND status = ?`
		args = append(args, f.Status)
	}
	if beforeMS > 0 {
		q += ` AND (time_ms < ? OR (time_ms = ? AND incident < ?))`
		args = append(args, beforeMS, beforeMS, beforeID)
	}
	q += ` ORDER BY time_ms DESC, incident DESC LIMIT ?`
	args = append(args, max)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var ids []decisions.Incident
	for rows.Next() {
		var id decisions.Incident
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]*Incident, 0, len(ids))
	for _, id := range ids {
		in, err := GetIncident(ctx, db, id)
		if err != nil {
			continue
		}
		out = append(out, in)
	}
	return out, nil
}
