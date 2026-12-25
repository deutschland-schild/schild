package impl

import (
	"context"
	"sync/atomic"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// Hints of the audit log (contracts/audit.md sections 4, 6 and 10):
// audit_stuck and audit_size. The state of the log is read on a slow path (it
// lies in two databases); the evaluation every 10 s sees only the last state
// (setAuditStatus).

// AuditStatus is the state of the audit log as watchAudit read it.
type AuditStatus struct {
	// Stuck: entries wait in the outbox of schild.db because audit.db
	// cannot be written; Waiting is how many.
	Stuck   bool
	Waiting int64
	// Large: audit.db is SizeHintBytes or larger. SizeBytes is its size,
	// Entries30d the entries of the last 30 days and TopActor the actor
	// with the most of them (a token id, a portal key id or a way).
	Large         bool
	SizeBytes     int64
	SizeHintBytes int64
	Entries30d    int64
	TopActor      string
}

// auditHintInputs holds the last state that was read.
type auditHintInputs struct {
	status atomic.Pointer[AuditStatus]
}

// setAuditStatus sets the inputs of audit_stuck and audit_size.
func (m *Monitor) setAuditStatus(s AuditStatus) {
	m.auditHintInputs.status.Store(&s)
}

// AuditStatus returns the last state handed in (nil before the first one).
func (m *Monitor) AuditStatus() *AuditStatus {
	return m.auditHintInputs.status.Load()
}

// auditHints sets audit_stuck and audit_size from the last state (every
// 10 s from evaluate, mu held; no I/O).
func (st *healthHints) auditHints(m *Monitor, now time.Time) {
	s := m.auditHintInputs.status.Load()
	if s == nil {
		return
	}
	st.set(now, s.Stuck, 0, cm.HintAuditStuck, "warning", "", float64(s.Waiting), 1)
	// The object is the actor with the most entries, and a hint is kept by
	// code and object: when another actor leads, the hint moves to the new
	// one and keeps its start instead of standing twice for 5 min.
	key := cm.HintAuditSize + "\x00" + s.TopActor
	if s.Large {
		for k, a := range st.active {
			if a.h.Code != cm.HintAuditSize || k == key {
				continue
			}
			delete(st.active, k)
			delete(st.pending, k)
			if _, ok := st.active[key]; !ok {
				a.h.Object = s.TopActor
				st.active[key] = a
			}
		}
	}
	st.set(now, s.Large, 0, cm.HintAuditSize, "notice", s.TopActor, float64(s.SizeBytes), float64(s.SizeHintBytes))
	if a, ok := st.active[key]; ok && s.Large {
		n := s.Entries30d
		a.h.Count = &n
	}
}

// auditStatusEvery: how often the state of the audit log is read. The read
// counts the outbox in schild.db and, from 1 GiB on, the entries of 30 days in
// audit.db, so it never happens for a request.
const auditStatusEvery = 10 * time.Minute

// watchAudit reads the state of the audit log at the start and every
// auditStatusEvery until ctx ends.
func (s *MonitoringState) watchAudit(ctx context.Context) {
	t := time.NewTicker(auditStatusEvery)
	defer t.Stop()
	for {
		s.checkAuditStatus(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// checkAuditStatus hands the state of the audit log to the monitor. A log that
// gets stuck or writes again is logged once.
func (s *MonitoringState) checkAuditStatus(ctx context.Context) {
	c := s.core.Load()
	auditLog := s.connected.Load().auditLog
	if auditLog == nil {
		return
	}
	now := auditHintStatus(auditLog.Status(ctx))
	prev := s.monitor.AuditStatus()
	s.monitor.setAuditStatus(now)
	was := prev != nil && prev.Stuck
	switch {
	case now.Stuck && !was:
		c.Log.Warn("audit log: entries wait in schild.db because audit.db cannot be written (hint audit_stuck); changes are still recorded", "waiting", now.Waiting, "dir", c.DataDir)
	case !now.Stuck && was:
		c.Log.Info("audit log: audit.db is written again")
	}
}

func auditHintStatus(s audit_log.Status) AuditStatus {
	return AuditStatus{Stuck: s.Stuck, Waiting: int64(s.Waiting), Large: s.Large, SizeBytes: s.SizeBytes,
		SizeHintBytes: audit_log.SizeHintBytes, Entries30d: s.Entries30d, TopActor: s.TopActor}
}
