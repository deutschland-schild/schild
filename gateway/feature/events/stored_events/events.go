// Package stored_events reads and writes the events and the incidents in schild.db: for the
// event log, which stores them, and for the APIs, which list them. Every function works in the
// transaction of its context (store.InTx).
//
// In a file without the tables, of a build that lacks the module events, there is nothing to
// read, and what is written is dropped.
//
// An event of this gateway goes through events.EventLog and not through InsertEvents, or the
// live streams and the observers do not hear of it.
package stored_events

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// EventRow is one local event with its indexed columns and the full
// CloudEvent JSON in Body.
type EventRow struct {
	Seq      int64
	ID       string
	Time     time.Time
	Type     string
	IP       string
	Country  string
	ASN      uint32
	Method   string
	Host     string
	Path     string
	Status   int
	Score    int
	Outcome  string
	Rules    []string
	Incident decisions.Incident
	Session  string
	UA       string
	Summary  string
	Body     []byte
	// Site is the website the request Host resolves to (v0.5, FEAT-04).
	Site string
	// Sampled is the request event's sampled flag (value class of the
	// size cap, ADR-0011); not read back.
	Sampled bool
}

// hasTables reports whether the file has the tables of the events.
func hasTables(db *store.Store) bool { return db.HasTable("events") }

const eventCols = "seq, id, time_ms, type, ip, country, asn, method, host, path, status, score, outcome, rules, incident, session, ua, summary, body, site"

func scanEvent(sc interface{ Scan(...any) error }) (*EventRow, error) {
	var e EventRow
	var t int64
	var rules string
	if err := sc.Scan(&e.Seq, &e.ID, &t, &e.Type, &e.IP, &e.Country, &e.ASN, &e.Method, &e.Host, &e.Path, &e.Status, &e.Score,
		&e.Outcome, &rules, &e.Incident, &e.Session, &e.UA, &e.Summary, &e.Body, &e.Site); err != nil {
		return nil, err
	}
	e.Time = store.FromMillis(t)
	e.Rules = store.SplitList(rules)
	return &e, nil
}

// InsertEvents sets the sequence numbers of newly inserted rows.
func InsertEvents(ctx context.Context, db *store.Store, rows []*EventRow) error {
	_, err := InsertNewEvents(ctx, db, rows)
	return err
}

// InsertNewEvents returns only rows inserted by this batch, in commit order.
// With an outer transaction, defer publication with AfterCommit.
func InsertNewEvents(ctx context.Context, db *store.Store, rows []*EventRow) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var inserted []*EventRow
	err := db.InTx(ctx, func(ctx context.Context) error {
		written, fresh, err := insertRows(ctx, db.Querier(ctx), rows)
		if err != nil {
			return err
		}
		if inserted = fresh; len(fresh) > 0 {
			db.NoteWritten(ctx, written)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return inserted, nil
}

// insertRows writes rows inside tx, sets their sequence numbers and
// returns the bytes written (payload and index keys) for the size cap.
func insertRows(ctx context.Context, tx store.Querier, rows []*EventRow) (int64, []*EventRow, error) {
	insert, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO events(id, time_ms, type, ip, ip_key, country, asn, method, host, path, status, score, outcome, rules, incident, session, ua, summary, body, site, cls)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return 0, nil, err
	}
	defer insert.Close()
	var insertRule *sql.Stmt // event_rules of alert events (alerts.go)
	var written int64
	var inserted []*EventRow
	for _, e := range rows {
		res, err := insert.ExecContext(ctx, e.ID, store.Millis(e.Time), e.Type, e.IP, clientip.KeyOf(e.IP), e.Country, e.ASN, e.Method, e.Host, e.Path, e.Status, e.Score,
			e.Outcome, store.JoinList(e.Rules), e.Incident, e.Session, e.UA, e.Summary, e.Body, e.Site, e.class())
		if err != nil {
			return 0, nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, nil, err
		}
		if n == 0 {
			continue
		}
		id, err := res.LastInsertId()
		if err != nil {
			return 0, nil, err
		}
		e.Seq = id
		written += e.bytes()
		if inserted == nil {
			inserted = make([]*EventRow, 0, len(rows))
		}
		inserted = append(inserted, e)
		if len(e.Rules) > 0 && e.isAlert() {
			if insertRule == nil {
				if insertRule, err = tx.PrepareContext(ctx, `INSERT OR IGNORE INTO event_rules(rule, site, time_ms, seq) VALUES(?, ?, ?, ?)`); err != nil {
					return 0, nil, err
				}
				defer insertRule.Close()
			}
			for _, r := range e.Rules {
				if _, err := insertRule.ExecContext(ctx, r, e.Site, store.Millis(e.Time), e.Seq); err != nil {
					return 0, nil, err
				}
			}
		}
	}
	return written, inserted, nil
}

// EventFilter selects events. Zero values do not filter.
type EventFilter struct {
	From, To time.Time
	Type     string
	Types    []string // any of these types (FEAT-05 hit lists)
	// SummaryPrefix filters on the summary column (e.g. "behaviour login_bruteforce ").
	SummaryPrefix string
	IP            string // exact address or CIDR
	Country       string
	ASN           *uint32
	Path          string // prefix
	Rule          string
	Outcome       string
	Session       string
	Q             string
	// Site is a website id (v0.5, FEAT-04); index events(site, seq).
	Site string
	// Outcomes: any of these outcomes.
	Outcomes []string
	// FEAT-04 amendment (2026-10-29), listEvents: NetClass is the client's net
	// class in the event body; Method an HTTP method, with OtherMethods set
	// every method outside that list instead (OTHER); Match a filter SQL
	// cannot express (ua_class), applied to the rows read (ListEvents).
	NetClass     netclass.Class
	Method       string
	OtherMethods []string
	Match        func(*EventRow) bool
}

// matchScanMax bounds the rows ListEvents reads for one page when the
// filter has a Match: a page may then hold fewer rows than asked, with a
// cursor to continue.
const matchScanMax = 20000

// where renders the filter as SQL text from constant fragments and "?"
// placeholders; every filter value is a bound argument, never SQL text.
func (f EventFilter) where() (string, []any, error) {
	var w []string
	var args []any
	if !f.From.IsZero() {
		w, args = append(w, "time_ms >= ?"), append(args, store.Millis(f.From))
	}
	if !f.To.IsZero() {
		w, args = append(w, "time_ms <= ?"), append(args, store.Millis(f.To))
	}
	if f.Type != "" {
		w, args = append(w, "type = ?"), append(args, f.Type)
	}
	if len(f.Types) > 0 {
		w = append(w, "type IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.Types)), ",")+")")
		for _, t := range f.Types {
			args = append(args, t)
		}
	}
	if f.SummaryPrefix != "" {
		w, args = append(w, `summary LIKE ? ESCAPE '\'`), append(args, store.EscapeLike(f.SummaryPrefix)+"%")
	}
	if f.IP != "" {
		if strings.Contains(f.IP, "/") {
			p, err := netip.ParsePrefix(f.IP)
			if err != nil {
				return "", nil, fmt.Errorf("ip: %w", err)
			}
			lo, hi := clientip.Range(p)
			w, args = append(w, "ip_key BETWEEN ? AND ?"), append(args, lo, hi)
		} else {
			a, err := netip.ParseAddr(f.IP)
			if err != nil {
				return "", nil, fmt.Errorf("ip: %w", err)
			}
			w, args = append(w, "ip_key = ?"), append(args, clientip.Key(a.Unmap()))
		}
	}
	if f.Country != "" {
		w, args = append(w, "country = ?"), append(args, f.Country)
	}
	if f.ASN != nil {
		w, args = append(w, "asn = ?"), append(args, *f.ASN)
	}
	if f.Path != "" {
		w, args = append(w, `path LIKE ? ESCAPE '\'`), append(args, store.EscapeLike(f.Path)+"%")
	}
	if f.Rule != "" {
		w, args = append(w, `rules LIKE ? ESCAPE '\'`), append(args, "%,"+store.EscapeLike(f.Rule)+",%")
	}
	if f.Outcome != "" {
		w, args = append(w, "outcome = ?"), append(args, f.Outcome)
	}
	if f.Session != "" {
		w, args = append(w, "session = ?"), append(args, f.Session)
	}
	if f.Site != "" {
		w, args = append(w, "site = ?"), append(args, f.Site)
	}
	if !f.NetClass.IsZero() {
		w, args = append(w, "json_extract(CAST(body AS TEXT), '$.data.client.geo.net_class') = ?"), append(args, f.NetClass)
	}
	if len(f.OtherMethods) > 0 {
		w = append(w, "method != '' AND method NOT IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.OtherMethods)), ",")+")")
		for _, m := range f.OtherMethods {
			args = append(args, m)
		}
	} else if f.Method != "" {
		w, args = append(w, "method = ?"), append(args, f.Method)
	}
	if len(f.Outcomes) > 0 {
		w = append(w, "outcome IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.Outcomes)), ",")+")")
		for _, o := range f.Outcomes {
			args = append(args, o)
		}
	}
	if f.Q != "" {
		q := "%" + store.EscapeLike(f.Q) + "%"
		w, args = append(w, `(path LIKE ? ESCAPE '\' OR ua LIKE ? ESCAPE '\' OR incident LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\')`), append(args, q, q, q, q)
	}
	return strings.Join(w, " AND "), args, nil
}

// ParseCursor decodes a list cursor ("" = start).
func ParseCursor(c string) (int64, error) {
	if c == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(c, "c"), 10, 64)
	if err != nil || n <= 0 || !strings.HasPrefix(c, "c") {
		return 0, errors.New("invalid cursor")
	}
	return n, nil
}

// FormatCursor encodes a list cursor.
func FormatCursor(seq int64) string { return "c" + strconv.FormatInt(seq, 10) }

// ListEvents returns events newest first. cursor is the seq to continue
// below (exclusive); 0 starts at the newest. next is 0 at the end.
func ListEvents(ctx context.Context, db *store.Store, f EventFilter, cursor int64, limit int) ([]*EventRow, int64, error) {
	if !hasTables(db) {
		return nil, 0, nil
	}
	if f.Match != nil {
		return listMatching(ctx, db, f, cursor, limit)
	}
	where, args, err := f.where()
	if err != nil {
		return nil, 0, err
	}
	if cursor > 0 {
		if where != "" {
			where += " AND "
		}
		where += "seq < ?"
		args = append(args, cursor)
	}
	q := "SELECT " + eventCols + " FROM events"
	if where != "" {
		q += " WHERE " + where
	}
	q += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*EventRow
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[len(out)-1].Seq
	}
	return out, next, rows.Err()
}

// listMatching reads pages of the SQL filter newest first and keeps the
// rows f.Match accepts, until limit rows or matchScanMax rows read; next
// then continues below the last row read.
func listMatching(ctx context.Context, db *store.Store, f EventFilter, cursor int64, limit int) ([]*EventRow, int64, error) {
	match := f.Match
	f.Match = nil
	const batch = 500
	var out []*EventRow
	scanned := 0
	for {
		rows, next, err := ListEvents(ctx, db, f, cursor, batch)
		if err != nil {
			return nil, 0, err
		}
		for i, e := range rows {
			scanned++
			if !match(e) {
				continue
			}
			out = append(out, e)
			if len(out) == limit {
				if i == len(rows)-1 && next == 0 {
					return out, 0, nil
				}
				return out, e.Seq, nil
			}
		}
		if next == 0 {
			return out, 0, nil
		}
		cursor = next
		if scanned >= matchScanMax {
			return out, cursor, nil
		}
	}
}

// EventsAfter returns events with after < seq <= through, oldest first.
func EventsAfter(ctx context.Context, db *store.Store, f EventFilter, after, through int64, limit int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	where, args, err := f.where()
	if err != nil {
		return nil, err
	}
	if where != "" {
		where += " AND "
	}
	where += "seq > ? AND seq <= ?"
	args = append(args, after, through, limit)
	rows, err := db.Querier(ctx).QueryContext(ctx, "SELECT "+eventCols+" FROM events WHERE "+where+" ORDER BY seq ASC LIMIT ?", args...)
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

// GetEvent returns one event by id.
func GetEvent(ctx context.Context, db *store.Store, id string) (*EventRow, error) {
	if !hasTables(db) {
		return nil, store.ErrNotFound
	}
	e, err := scanEvent(db.Querier(ctx).QueryRowContext(ctx, "SELECT "+eventCols+" FROM events WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return e, err
}

// MaxSeq returns the newest event sequence number.
func MaxSeq(ctx context.Context, db *store.Store) (int64, error) {
	if !hasTables(db) {
		return 0, nil
	}
	var n sql.NullInt64
	err := db.Querier(ctx).QueryRowContext(ctx, "SELECT MAX(seq) FROM events").Scan(&n)
	return n.Int64, err
}

// Related returns other events of the same session or IP within window.
func Related(ctx context.Context, db *store.Store, e *EventRow, window time.Duration, limit int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	if e.IP == "" && e.Session == "" {
		return nil, nil
	}
	q := "SELECT " + eventCols + " FROM events WHERE id != ? AND time_ms BETWEEN ? AND ? AND (ip_key = ?"
	args := []any{e.ID, store.Millis(e.Time.Add(-window)), store.Millis(e.Time.Add(window)), clientip.KeyOf(e.IP)}
	if e.Session != "" {
		q += " OR session = ?"
		args = append(args, e.Session)
	}
	q += ") ORDER BY seq DESC LIMIT ?"
	args = append(args, limit)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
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

// CountEvents counts events matching f.
func CountEvents(ctx context.Context, db *store.Store, f EventFilter) (int, error) {
	if !hasTables(db) {
		return 0, nil
	}
	where, args, err := f.where()
	if err != nil {
		return 0, err
	}
	q := "SELECT COUNT(*) FROM events"
	if where != "" {
		q += " WHERE " + where
	}
	var n int
	err = db.Querier(ctx).QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// EventsByIncident returns the events of one incident, oldest first (FEAT-12, FEAT-11).
func EventsByIncident(ctx context.Context, db *store.Store, incident decisions.Incident, limit int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	rows, err := db.Querier(ctx).QueryContext(ctx, "SELECT "+eventCols+" FROM events WHERE incident = ? ORDER BY seq ASC LIMIT ?", incident, limit)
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

// RequestLite is the part of a stored request event a rate-limit dry run
// needs (FEAT-05).
type RequestLite struct {
	Time                   time.Time
	IP, Method, Host, Path string
}

// RequestsSince returns stored request events since from, oldest first, at
// most limit rows; pathPrefix narrows by the literal start of a route.
func RequestsSince(ctx context.Context, db *store.Store, from time.Time, pathPrefix string, limit int) ([]RequestLite, error) {
	if !hasTables(db) {
		return nil, nil
	}
	q := `SELECT time_ms, ip, method, host, path FROM events WHERE time_ms >= ? AND type IN (?, ?)`
	args := []any{store.Millis(from), "schild.request.evaluated.v1", "schild.request.blocked.v1"}
	if pathPrefix != "" {
		q += ` AND path LIKE ? ESCAPE '\'`
		args = append(args, store.EscapeLike(pathPrefix)+"%")
	}
	q += ` ORDER BY seq ASC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Querier(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestLite
	for rows.Next() {
		var r RequestLite
		var t int64
		if err := rows.Scan(&t, &r.IP, &r.Method, &r.Host, &r.Path); err != nil {
			return nil, err
		}
		r.Time = store.FromMillis(t)
		out = append(out, r)
	}
	return out, rows.Err()
}

// EventsInRange reads events with time in [from, to) newest first, starting
// after the cursor position (beforeMS, beforeSeq; 0 = from the top), at most
// max rows (an index range on events(time_ms), no scan).
func EventsInRange(ctx context.Context, db *store.Store, from, to time.Time, site string, beforeMS, beforeSeq int64, max int) ([]*EventRow, error) {
	if !hasTables(db) {
		return nil, nil
	}
	q := `SELECT ` + eventCols + ` FROM events WHERE time_ms >= ? AND time_ms < ?`
	args := []any{store.Millis(from), store.Millis(to)}
	if site != "" {
		q += ` AND site = ?`
		args = append(args, site)
	}
	if beforeMS > 0 {
		q += ` AND (time_ms < ? OR (time_ms = ? AND seq < ?))`
		args = append(args, beforeMS, beforeMS, beforeSeq)
	}
	q += ` ORDER BY time_ms DESC, seq DESC LIMIT ?`
	args = append(args, max)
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
