// Package retention deletes what schild.db and the audit log keep longer than the
// settings allow:
//
//   - addresses are shortened after retention.raw_ip_days
//   - events, incidents and summaries go after their days
//   - what ended goes too: exceptions, sessions, kept blocks, own IPs
//   - above retention.max_size_mb the oldest rows go first (ADR-0011)
//   - audit entries go after audit.keep_days
//
// How the rows are found and deleted is in package store. The request ring and the
// numbers of the monitoring are files of their own and look after themselves.
package retention

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Retention is the background work that deletes old data.
type Retention struct {
	// dependencies
	store *store.Store
	audit audit_log.AuditLog // nil until UseAuditLog
	// settings are the effective ones. They are asked for at every pass, so a change in the dashboard or a
	// reload needs no restart.
	settings func() RetentionConfig
	log      *slog.Logger

	// state
	sizeCapUnreachable atomic.Bool
	// sizeCapWarnedAt limits the warning about it to one per hour.
	sizeCapWarnedAt time.Time
}

func NewRetention(st *store.Store, settings func() RetentionConfig, log *slog.Logger) *Retention {
	return &Retention{store: st, settings: settings, log: log}
}

// UseAuditLog names the log that gets the entries and loses its old ones. Called once, before
// Run.
func (r *Retention) UseAuditLog(audit audit_log.AuditLog) { r.audit = audit }

// SizeCapUnreachable reports that schild.db stays above retention.max_size_mb
// although everything that may go is gone (hint store_cap_unreachable, ADR-0011).
func (r *Retention) SizeCapUnreachable() bool { return r.sizeCapUnreachable.Load() }

// Run applies all limits at the start and every 10 minutes, and the size cap alone
// as soon as the writers wrote a tenth of it (storage.CheckDue, ADR-0011). It ends
// with ctx.
func (r *Retention) Run(ctx context.Context) {
	sched := store.NewCapScheduler(r.store)
	r.runIfDue(ctx, sched)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.runIfDue(ctx, sched)
		}
	}
}

func (r *Retention) runIfDue(ctx context.Context, sched *store.CapScheduler) {
	now := time.Now()
	maxMB := r.settings().MaxSizeMB
	if !sched.Due(now, maxMB) {
		return
	}
	full := sched.Full(now)
	sched.Ran(now)
	if full {
		r.RunOnce(ctx)
		return
	}
	res, err := r.store.SizeCap(ctx, maxMB)
	if err != nil {
		r.log.Error("size cap", "err", err)
		return
	}
	r.noteSizeCap(res, time.Now())
	if n := res.Total(); n > 0 {
		r.log.Info("size cap applied", "deleted_size", n-res.Calls, "agent_calls_trimmed", res.Calls, "used_bytes", res.UsedAfter, "cap_bytes", res.CapBytes)
	}
}

// RunOnce applies all limits now.
func (r *Retention) RunOnce(ctx context.Context) {
	c := r.settings()
	res, err := r.store.ApplyRetention(ctx, time.Now().UTC(), store.Retention{RawIPDays: c.RawIPDays, EventsDays: c.EventsDays, MaxSizeMB: c.MaxSizeMB, SummariesDays: c.SummariesDays,
		Expired: r.auditExpiredOwnIPs}, store.TruncateBody)
	if err != nil {
		r.log.Error("retention", "err", err)
		return
	}
	calls := 0
	if res.Cap != nil {
		calls = res.Cap.Calls
		r.noteSizeCap(res.Cap, time.Now())
	}
	r.deleteOldAuditEntries(ctx)
	r.auditExpiredTokens(ctx)
	if res.Truncated+res.Deleted+res.DeletedSize+calls+res.KeptBlocks+res.Allow > 0 {
		r.log.Info("retention applied", "ip_truncated", res.Truncated, "deleted_age", res.Deleted, "deleted_size", res.DeletedSize, "agent_calls_trimmed", calls,
			"kept_blocks_ended", res.KeptBlocks, "allowlist_expired", res.Allow)
	}
}

func (r *Retention) noteSizeCap(res *store.CapResult, now time.Time) {
	r.sizeCapUnreachable.Store(res.Unreachable)
	if res.Unreachable && now.Sub(r.sizeCapWarnedAt) >= time.Hour {
		r.sizeCapWarnedAt = now
		r.log.Warn("schild.db stays above retention.max_size_mb: every value class is at its floor of newest rows (store_cap_unreachable)",
			"used_bytes", res.UsedAfter, "cap_bytes", res.CapBytes)
	}
}

// deleteOldAuditEntries follows audit.keep_days (contracts/audit.md section 6), not
// the settings of the retention.
func (r *Retention) deleteOldAuditEntries(ctx context.Context) {
	n, err := r.audit.Retain(ctx)
	if err != nil {
		r.log.Error("audit log retention", "err", err)
		return
	}
	if n > 0 {
		r.log.Info("audit log: entries past audit.keep_days deleted", "deleted", n)
	}
}

// auditExpiredOwnIPs writes allowlist.remove for the own IPs whose time is over,
// in the transaction that removes them (store.Retention.Expired).
func (r *Retention) auditExpiredOwnIPs(ctx context.Context, gone []store.AllowEntry) error {
	var entries []audit_log.AuditEntry
	for i := range gone {
		entries = append(entries, audit_log.AuditEntry{Action: "allowlist.remove", Operation: "system:expiry", Actor: audit_log.System(),
			Subject: gone[i].ID, Before: gone[i].AuditState()})
	}
	return r.audit.Write(ctx, entries...)
}

// auditExpiredTokens writes token.expire for every agent token whose time
// is over, once: a token is looked up long after it ended. In a group the
// tokens are shared; the node that sees the end first writes the entry, and
// a node that holds that entry writes none.
func (r *Retention) auditExpiredTokens(ctx context.Context) {
	tokens, err := r.store.ListAgentTokens(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, t := range tokens {
		if !t.RevokedAt.IsZero() || now.Before(t.Expires) {
			continue
		}
		mark := "token_expired:" + t.ID
		if v, err := r.store.AuditState(ctx, mark); err != nil || v != "" {
			continue
		}
		have, _, err := r.audit.List(ctx, audit_log.Filter{Action: "token.expire", Subject: "token", SubjectID: t.ID}, "", 1)
		if err != nil {
			continue
		}
		err = r.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
			if len(have) == 0 {
				rec.Add(audit_log.AuditEntry{Action: "token.expire", Operation: "system:expiry", Actor: audit_log.System(), Subject: t.ID, Time: t.Expires,
					Before: map[string]any{"scope": t.Scope, "label": t.Label, "expires": t.Expires.UTC().Format(time.RFC3339)}})
			}
			return r.store.SetAuditState(ctx, mark, "1")
		})
		if err != nil {
			r.log.Warn("audit log: the end of a token is not recorded", "token", t.ID, "err", err)
		}
	}
}
