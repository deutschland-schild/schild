package stored_events

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// What a group of gateways reads and writes of events and incidents
// (ADR-0010): every node keeps the events of every node, so each
// dashboard shows the group, also what a node wrote that is gone.

// sourceOf reads the CloudEvents source of a stored event.
func sourceOf(body []byte) string {
	var e struct {
		Source string `json:"source"`
	}
	if !bytes.Contains(body, []byte(`"source"`)) || json.Unmarshal(body, &e) != nil {
		return ""
	}
	return e.Source
}

// EventsOfSource returns events after a sequence number that this node
// wrote itself (their CloudEvents source is source), in the order of their
// sequence numbers, and the last sequence number it looked at: the cursor
// of the next call. It looks at scan rows at most and returns limit rows at
// most, so a call next to traffic is short.
func EventsOfSource(ctx context.Context, db *store.Store, source string, after int64, scan, limit int) (rows []*EventRow, next int64, err error) {
	if !hasTables(db) {
		return nil, after, nil
	}
	rs, err := db.Querier(ctx).QueryContext(ctx, "SELECT "+eventCols+", cls FROM events WHERE seq > ? ORDER BY seq LIMIT ?", after, scan)
	if err != nil {
		return nil, after, err
	}
	defer rs.Close()
	next = after
	for rs.Next() {
		var e EventRow
		var asn int64
		var t int64
		var rules string
		var cls int
		if err := rs.Scan(&e.Seq, &e.ID, &t, &e.Type, &e.IP, &e.Country, &asn, &e.Method, &e.Host, &e.Path, &e.Status, &e.Score, &e.Outcome, &rules,
			&e.Incident, &e.Session, &e.UA, &e.Summary, &e.Body, &e.Site, &cls); err != nil {
			return nil, after, err
		}
		if len(rows) >= limit {
			break
		}
		next = e.Seq
		if sourceOf(e.Body) != source {
			continue
		}
		e.Time, e.ASN, e.Rules = store.FromMillis(t), uint32(asn), store.SplitList(rules)
		// The value class of the size cap travels as the sampled flag.
		probe := EventRow{Type: e.Type, Outcome: e.Outcome, Sampled: true}
		if with := probe.class(); with == cls {
			probe.Sampled = false
			e.Sampled = probe.class() != cls
		}
		rows = append(rows, &e)
	}
	return rows, next, rs.Err()
}

// IncidentsOfSource returns incidents that changed at or after sinceMS and
// whose event this node wrote itself, at most limit, oldest change first.
func IncidentsOfSource(ctx context.Context, db *store.Store, source string, sinceMS int64, limit int) ([]*Incident, error) {
	if !hasTables(db) {
		return nil, nil
	}
	if source == "" || limit <= 0 {
		return nil, nil
	}
	rs, err := db.Querier(ctx).QueryContext(ctx, `SELECT i.incident, i.event_id, i.time_ms, i.ip, i.status, i.reason, i.sources, i.unblocked_ms, i.site, i.count, i.first_ms, i.last_ms
		FROM incidents i JOIN events e ON e.id = i.event_id
		WHERE max(i.last_ms, i.unblocked_ms, i.time_ms) >= ?
		  AND CASE WHEN json_valid(CAST(e.body AS TEXT)) THEN json_extract(CAST(e.body AS TEXT), '$.source') END = ?
		ORDER BY max(i.last_ms, i.unblocked_ms, i.time_ms) LIMIT ?`, sinceMS, source, limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []*Incident
	for rs.Next() {
		var in Incident
		var t, unblocked, first, last int64
		if err := rs.Scan(&in.Incident, &in.EventID, &t, &in.IP, &in.Status, &in.Reason, &in.Sources, &unblocked, &in.Site, &in.Count, &first, &last); err != nil {
			return nil, err
		}
		in.Time, in.FirstSeen, in.LastSeen = store.FromMillis(t), store.FromMillis(first), store.FromMillis(last)
		in.UnblockedAt = store.FromMillis(unblocked)
		out = append(out, &in)
	}
	return out, rs.Err()
}

// MergeIncident stores an incident another node of the group wrote, or
// takes over what changed of one this node holds already: a higher count, a
// later last request, and that it was unblocked.
func MergeIncident(ctx context.Context, db *store.Store, in *Incident) error {
	if !hasTables(db) {
		return nil
	}
	if err := InsertIncident(ctx, db, in); err != nil {
		return err
	}
	var unblocked int64
	if !in.UnblockedAt.IsZero() {
		unblocked = store.Millis(in.UnblockedAt)
	}
	// A row a node made from a block's record (it knew no more than the
	// address and the source) takes what the incident says.
	if _, err := db.Querier(ctx).ExecContext(ctx, `UPDATE incidents SET reason = ?, site = ?,
		event_id = CASE WHEN event_id = '' THEN ? ELSE event_id END,
		sources = CASE WHEN ? != '[]' THEN ? ELSE sources END,
		time_ms = ?, first_ms = min(first_ms, ?)
		WHERE incident = ? AND reason = '' AND site = '' AND ? != ''`,
		in.Reason, in.Site, in.EventID, in.Sources, in.Sources, store.Millis(in.Time), store.Millis(in.Time), in.Incident, in.Reason+in.Site); err != nil {
		return err
	}
	_, err := db.Querier(ctx).ExecContext(ctx, `UPDATE incidents SET count = max(count, ?), last_ms = max(last_ms, ?),
		status = CASE WHEN ? != 0 AND unblocked_ms = 0 THEN ? ELSE status END,
		unblocked_ms = CASE WHEN unblocked_ms = 0 THEN ? ELSE unblocked_ms END
		WHERE incident = ?`, max(in.Count, 1), store.Millis(in.LastSeen), unblocked, in.Status, unblocked, in.Incident)
	return err
}
