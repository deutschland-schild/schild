package store

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// Retention limits (retention of the module storage, concept 24 V1).
type Retention struct {
	RawIPDays     int
	EventsDays    int
	MaxSizeMB     int
	SummariesDays int
	// Expired is told the own IPs whose time is over, in the transaction
	// that removes them; its error keeps them. Nil: nobody is told.
	Expired func(ctx context.Context, gone []AllowEntry) error
}

// RetentionResult counts what one run changed.
type RetentionResult struct {
	Truncated    int
	Deleted      int
	DeletedSize  int
	SummariesOld int
	// Allow: expired allowlist entries deleted (ADR-0011).
	Allow int
	// Ended are the rows of the features whose time was over, by table.
	Ended map[string]int
	// Cap is the size-cap pass (nil with max_size_mb 0).
	Cap *CapResult
}

// TruncateFunc rewrites the stored CloudEvent JSON with a shortened address.
type TruncateFunc func(body []byte, short string) []byte

// ApplyRetention truncates raw IPs, deletes old events, incidents and
// summaries, ended kept blocks and expired allowlist rows, and runs one
// size-cap pass (ADR-0011).
func (s *Store) ApplyRetention(ctx context.Context, now time.Time, r Retention, trunc TruncateFunc) (*RetentionResult, error) {
	res := &RetentionResult{}
	if err := s.cleanEvents(ctx, now, r, trunc, res); err != nil {
		return res, err
	}
	if _, err := s.q(ctx).ExecContext(ctx, "DELETE FROM exceptions WHERE expires_ms < ?", Millis(now)); err != nil {
		return res, err
	}
	ended, err := s.deleteEnded(ctx, now)
	res.Ended = ended
	if err != nil {
		return res, err
	}
	n, err := s.pruneAllow(ctx, now, r.Expired)
	res.Allow = n
	if err != nil {
		return res, err
	}
	// Size cap (ADR-0011, capacity.go).
	if r.MaxSizeMB > 0 {
		c, err := s.SizeCap(ctx, r.MaxSizeMB)
		res.Cap = c
		if c != nil {
			res.DeletedSize = c.Total() - c.Calls
		}
		if err != nil {
			return res, err
		}
	}
	_, _ = s.q(ctx).ExecContext(ctx, "PRAGMA incremental_vacuum")
	return res, nil
}

// cleanEvents shortens the addresses of old events and incidents, and deletes the oldest of them
// and of the summaries. A file whose builds never had the module events lacks these tables, and
// there is nothing to do.
func (s *Store) cleanEvents(ctx context.Context, now time.Time, r Retention, trunc TruncateFunc, res *RetentionResult) error {
	if !s.HasTable("events") {
		return nil
	}
	ipCut := Millis(now.Add(-time.Duration(r.RawIPDays) * 24 * time.Hour))
	for {
		n, err := s.truncateBatch(ctx, ipCut, trunc)
		if err != nil {
			return err
		}
		res.Truncated += n
		if n == 0 {
			break
		}
	}
	// Incidents keep only the truncated address after the raw-IP period too.
	if err := s.truncateIncidents(ctx, ipCut); err != nil {
		return err
	}
	evCut := Millis(now.Add(-time.Duration(r.EventsDays) * 24 * time.Hour))
	x, err := s.q(ctx).ExecContext(ctx, "DELETE FROM events WHERE time_ms < ?", evCut)
	if err != nil {
		return err
	}
	n, _ := x.RowsAffected()
	res.Deleted = int(n)
	if _, err := s.q(ctx).ExecContext(ctx, "DELETE FROM incidents WHERE time_ms < ?", evCut); err != nil {
		return err
	}
	sumCut := now.Add(-time.Duration(r.SummariesDays)*24*time.Hour).Unix() / 3600
	if x, err = s.q(ctx).ExecContext(ctx, "DELETE FROM summaries WHERE hour < ?", sumCut); err != nil {
		return err
	}
	n, _ = x.RowsAffected()
	res.SummariesOld = int(n)
	return nil
}

func (s *Store) truncateIncidents(ctx context.Context, before int64) error {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT incident, ip FROM incidents WHERE time_ms < ?", before)
	if err != nil {
		return err
	}
	type pair struct{ id, ip string }
	var ps []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.ip); err != nil {
			rows.Close()
			return err
		}
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range ps {
		a, err := netip.ParseAddr(p.ip)
		if err != nil {
			continue
		}
		if short := clientip.Truncate(a).String(); short != p.ip {
			if _, err := s.q(ctx).ExecContext(ctx, "UPDATE incidents SET ip = ? WHERE incident = ?", short, p.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// pruneAllow deletes stored allowlist entries whose expiry passed (config
// entries are not stored). It bumps the allowlist version when it deleted
// one.
func (s *Store) pruneAllow(ctx context.Context, now time.Time, expired func(ctx context.Context, gone []AllowEntry) error) (int, error) {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT id, expires FROM allowlist WHERE expires NOT IN ('', 'never')")
	if err != nil {
		return 0, err
	}
	var gone []string
	for rows.Next() {
		var id string
		var expires allow.Expiry
		if err := rows.Scan(&id, &expires); err != nil {
			rows.Close()
			return 0, err
		}
		if expires.Passed(now) {
			gone = append(gone, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(gone) == 0 {
		return 0, nil
	}
	// One transaction: the entries leave, and expired is told them while
	// it can still write with the change (the audit log).
	err = s.InTx(ctx, func(ctx context.Context) error {
		var rows []AllowEntry
		if expired != nil {
			for _, id := range gone {
				e, err := s.GetAllow(ctx, id)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				rows = append(rows, *e)
			}
		}
		st := txOf(ctx)
		if err := deleteIn(ctx, st.tx, "allowlist", "id", gone); err != nil {
			return err
		}
		if err := bumpAllowVersion(ctx, st.tx); err != nil {
			return err
		}
		if expired != nil && len(rows) > 0 {
			return expired(ctx, rows)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(gone), nil
}

func (s *Store) truncateBatch(ctx context.Context, cut int64, trunc TruncateFunc) (int, error) {
	rows, err := s.q(ctx).QueryContext(ctx, "SELECT seq, ip, body FROM events WHERE ip_truncated = 0 AND time_ms < ? LIMIT 2000", cut)
	if err != nil {
		return 0, err
	}
	type upd struct {
		seq   int64
		ip    string
		body  []byte
		short string
	}
	var ups []upd
	for rows.Next() {
		var u upd
		if err := rows.Scan(&u.seq, &u.ip, &u.body); err != nil {
			rows.Close()
			return 0, err
		}
		u.short = u.ip
		if a, err := netip.ParseAddr(u.ip); err == nil {
			u.short = clientip.Truncate(a).String()
		}
		if trunc != nil && u.ip != "" {
			u.body = trunc(u.body, u.short)
		}
		ups = append(ups, u)
	}
	rows.Close()
	// A read that broke off must not pass for "nothing left to truncate".
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ups) == 0 {
		return 0, nil
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, u := range ups {
		if _, err := tx.ExecContext(ctx, "UPDATE events SET ip = ?, ip_key = ?, ip_truncated = 1, body = ? WHERE seq = ?", u.short, clientip.KeyOf(u.short), u.body, u.seq); err != nil {
			return 0, err
		}
	}
	return len(ups), tx.Commit()
}
