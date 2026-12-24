package core

import (
	"context"
	"io"
	"os"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// makeAudit makes the audit log of this gateway (FEAT-16): audit.db in the
// data directory, a file of its own outside retention.max_size_mb and the
// disk budget. It opens with the storage (useStorage). It never keeps the
// gateway from starting because of its size; a file that cannot be read is
// kept under another name and a new log starts (audit_log.Log.Open).
func (gw *Gateway) makeAudit(cfg *config.Site) {
	stream, err := auditStream(cfg.Audit.Stream)
	if err != nil {
		// The copy never holds the gateway back: said once, and the log
		// itself is written.
		gw.log.Error("audit.stream cannot be opened: the audit log is written, the copy is not", "stream", cfg.Audit.Stream, "err", err)
	}
	gw.auditStream = stream
	gw.Audit = audit_log.NewLog(audit_log.Options{
		Node:     cfg.NodeName,
		KeepDays: func() int64 { return gw.Config().Audit.Days() },
		Stream:   stream,
		Log:      gw.log,
		Now:      gw.opts.Now,
	})
}

// auditStream opens the copy of the audit log: stdout, or a file that is
// appended to (mode 0600: an entry holds addresses and names).
func auditStream(target string) (io.Writer, error) {
	switch target {
	case "":
		return nil, nil
	case "stdout":
		return os.Stdout, nil
	}
	return os.OpenFile(target, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}

// closeAudit closes the audit log and the file of its copy.
func (gw *Gateway) closeAudit() {
	_ = gw.Audit.Close()
	if c, ok := gw.auditStream.(io.Closer); ok && gw.auditStream != io.Writer(os.Stdout) {
		_ = c.Close()
	}
}

// putAudited writes a value the gateway keeps under a key and the entries of
// the change in one transaction of schild.db (contracts/audit.md section
// 4). entries builds them from the origin of the change, which the handler
// of the call put into ctx. A change without an origin (a member of the
// group handed it over, the start read it) writes the value alone. The
// caller may hold its own lock: the transaction is around this write only.
func (gw *Gateway) putAudited(ctx context.Context, key string, raw []byte, entries func(o audit_log.Origin) []audit_log.Entry) error {
	return gw.writeAudited(ctx, entries, func(ctx context.Context) error { return gw.Store.Put(ctx, key, raw) })
}

// writeAudited is putAudited for any write of the store.
func (gw *Gateway) writeAudited(ctx context.Context, entries func(o audit_log.Origin) []audit_log.Entry, write func(ctx context.Context) error) error {
	return gw.Audit.Change(ctx, entries, write)
}

// one is the entries of a change with a single entry.
func one(action, subject, website string, before, after any) func(o audit_log.Origin) []audit_log.Entry {
	return audit_log.One(action, subject, website, before, after)
}

func asMap(v any) map[string]any { return audit_log.AsMap(v) }
