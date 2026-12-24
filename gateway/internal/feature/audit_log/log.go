// Package audit_log is the audit log of a gateway (FEAT-16, contracts/audit.md):
// who changed what, when, through which way, and what it was before.
//
// An entry is written into the outbox of schild.db in the transaction of its
// change (Tx, Write). The running gateway moves it to audit.db, a file of its
// own outside the size cap, and reads from there. A command on the host
// writes into the outbox alone (ForStore); the gateway moves its entries at
// the next start or move.
//
// The contract of an entry (what is recorded, what a viewer sees, what its
// age deletes) is contract/audit; nothing here decides it again.
package audit_log

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// FileName of the log in the data directory.
const FileName = "audit.db"

// SizeHintBytes: from this size on the hint audit_size names the growth.
const SizeHintBytes = int64(1) << 30

// StuckAfter: entries that wait longer in the outbox make the hint
// audit_stuck.
const StuckAfter = time.Minute

const fileSchema = `
CREATE TABLE IF NOT EXISTS entries (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  t_ms INTEGER NOT NULL,
  time_ms INTEGER NOT NULL,
  class TEXT NOT NULL,
  action TEXT NOT NULL,
  way TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  subject_id TEXT NOT NULL DEFAULT '',
  website TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL DEFAULT '',
  incident TEXT NOT NULL DEFAULT '',
  own INTEGER NOT NULL DEFAULT 0,
  open INTEGER NOT NULL DEFAULT 0,
  body BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_time ON entries(time_ms, seq);
CREATE INDEX IF NOT EXISTS entries_keep ON entries(class, t_ms, id);
CREATE INDEX IF NOT EXISTS entries_action ON entries(action, time_ms);
CREATE INDEX IF NOT EXISTS entries_way ON entries(way, time_ms);
CREATE INDEX IF NOT EXISTS entries_website ON entries(website, time_ms) WHERE website != '';
CREATE INDEX IF NOT EXISTS entries_actor ON entries(actor, time_ms) WHERE actor != '';
CREATE INDEX IF NOT EXISTS entries_session ON entries(session, time_ms) WHERE session != '';
CREATE INDEX IF NOT EXISTS entries_subject ON entries(subject, subject_id, time_ms);
CREATE INDEX IF NOT EXISTS entries_event ON entries(event, time_ms) WHERE event != '';
CREATE INDEX IF NOT EXISTS entries_incident ON entries(incident, time_ms) WHERE incident != '';
CREATE INDEX IF NOT EXISTS entries_open ON entries(open) WHERE open = 1;
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
`

// Reasons of audit.start.
const (
	StartFirst      = "first"
	StartMissing    = "missing"
	StartUnreadable = "unreadable"
)

// Options of Open.
type Options struct {
	// Node is the node name of this gateway's entries: the CloudEvents
	// source of its events without schild://.
	Node string
	// KeepDays is audit.keep_days now; 0 is unlimited.
	KeepDays func() int64
	// Stream receives every entry of this node as one JSON line
	// (audit.stream); nil: no copy.
	Stream io.Writer
	Log    *slog.Logger
	Now    func() time.Time
}

// Log is the audit log of a node.
type Log struct {
	st   *store.Store
	db   *sql.DB // audit.db; nil for a command on the host
	path string
	opts Options
	node atomic.Pointer[string]

	// moveMu: one move at a time.
	moveMu sync.Mutex
	kick   chan struct{}
	// moveErr is the error of the last move, nil after a good one.
	moveErr atomic.Pointer[error]
	// streamFailed counts the lines the copy could not take.
	streamFailed atomic.Int64
	streamMu     sync.Mutex
	// differing counts entries of members that came with another content
	// under an id this node holds.
	differing atomic.Int64
	// skipped counts entries of members that did not pass the check.
	skipped atomic.Int64

	refused refused
	budget  budget
}

func dsn(path string, readOnly bool) string {
	d := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=journal_size_limit(67108864)&_txlock=immediate"
	if readOnly {
		d = "file:" + path + "?mode=ro&_pragma=busy_timeout(10000)"
	}
	return d
}

// ForStore returns the log of a command on the host: it writes into the
// outbox of st and reads nothing. node is the node name of the entries; the
// name the gateway stored at its last start wins.
func ForStore(ctx context.Context, st *store.Store, node string) *Log {
	l := &Log{st: st}
	if n, err := st.AuditState(ctx, nodeKey); err == nil && n != "" {
		node = n
	}
	if node == "" {
		node = "schild"
	}
	l.node.Store(&node)
	return l
}

const nodeKey = "node"

// openState carries what one Open learned about the file: the reason a new
// log starts ("" for a file that keeps its log) and the log name the file
// holds ("" in a new file).
type openState struct {
	reason string
	name   string
}

// Open is NewLog and Log.Open in one, for who has the store already.
func Open(ctx context.Context, st *store.Store, path string, opts Options) (*Log, error) {
	l := NewLog(opts)
	if err := l.Open(ctx, st, path); err != nil {
		return nil, err
	}
	return l, nil
}

// NewLog makes the log of a running gateway. Those who write entries can keep it from
// then on; the first entry can be written and read after Open. The node is called schild
// when opts names none.
func NewLog(opts Options) *Log {
	l := &Log{opts: opts, kick: make(chan struct{}, 1)}
	l.refused.wake = make(chan struct{}, 1)
	node := opts.Node
	if node == "" {
		node = "schild"
	}
	l.node.Store(&node)
	return l
}

// UseNode names this gateway in the entries in place of Options.Node. Called before Open.
func (l *Log) UseNode(node string) { l.node.Store(&node) }

// Open opens audit.db at path and starts a new log when there is none (audit.start). An
// unreadable file is renamed, never deleted. Called once, before anybody uses the log.
func (l *Log) Open(ctx context.Context, st *store.Store, path string) error {
	l.st, l.path = st, path
	if err := st.SetAuditState(ctx, nodeKey, l.Node()); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	s := &openState{}
	if err := s.checkPath(ctx, st, path); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	if err := s.open(ctx, l); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	if err := l.finishOpen(ctx, s); err != nil {
		s.closeDB(l)
		return fmt.Errorf("audit log: %w", err)
	}
	if err := l.Move(ctx); err != nil && l.opts.Log != nil {
		l.opts.Log.Warn("audit log: entries wait in schild.db, audit.db could not be written", "err", err)
	}
	return nil
}

// checkPath decides whether Open starts a new log: the file is not there
// (first start, or missing after a gateway held one). An error is a path
// that cannot be checked at all.
func (s *openState) checkPath(ctx context.Context, st *store.Store, path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.reason = StartMissing
	if had, _ := st.AuditState(ctx, store.AuditHadFile); had == "" {
		s.reason = StartFirst
	}
	return nil
}

// open opens audit.db and keeps its name in s. When a new log is due
// already, a file that cannot be opened is that error.
func (s *openState) open(ctx context.Context, l *Log) error {
	db, name, err := openFile(l.path)
	if err != nil && s.reason == "" {
		// Unreadable: keep the file under another name and start anew.
		if db, name, err = s.replace(ctx, l, err); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	l.db, s.name = db, name
	return nil
}

// replace moves the unreadable file aside (never deletes it) and opens a
// new one. A file that cannot be moved away is the error of the first
// attempt together with the reason it was not moved.
func (s *openState) replace(ctx context.Context, l *Log, cause error) (*sql.DB, string, error) {
	moved := l.path + ".unreadable-" + l.now().Format("20060102T150405Z")
	if err := os.Rename(l.path, moved); err != nil {
		return nil, "", fmt.Errorf("%s is unreadable (%v) and cannot be moved away: %w", l.path, cause, err)
	}
	for _, ext := range []string{"-wal", "-shm"} {
		_ = os.Rename(l.path+ext, moved+ext)
	}
	if l.opts.Log != nil {
		l.opts.Log.Error("audit.db is unreadable: kept under another name, a new log starts", "path", l.path, "kept_as", moved, "err", cause)
	}
	s.reason = StartUnreadable
	return openFile(l.path)
}

// closeDB closes audit.db after Open failed.
func (s *openState) closeDB(l *Log) {
	if l.db != nil {
		l.db.Close()
		l.db = nil
	}
}

// resolveName is the name of the log this start writes: a first start
// keeps the name a command on the host may have written; a missing or
// unreadable file starts a new log (with the configuration of every source
// forgotten); any other start takes the name of schild.db, and with another
// schild.db than the one that wrote the file the numbers of the file are
// adopted.
func (s *openState) resolveName(ctx context.Context, l *Log) (string, error) {
	switch s.reason {
	case StartFirst:
		// A command on the host may have written before the first start:
		// its name stays.
		return l.st.AuditLogName(ctx)
	case StartMissing, StartUnreadable:
		return l.freshName(ctx)
	}
	return l.keptName(ctx, s.name)
}

// freshName starts a new log under a new name, with the configuration of
// every source forgotten: a new log draws a new key (AuditConfigKey).
func (l *Log) freshName(ctx context.Context) (string, error) {
	name, err := l.st.NewAuditLog(ctx)
	if err == nil {
		err = l.st.ClearAuditConfig(ctx)
	}
	if err != nil {
		return "", err
	}
	return name, nil
}

// keptName takes the name of an existing file: the one the file holds,
// the one schild.db holds, or (when both are empty) the name of the log of
// this node. The numbers schild.db keeps follow the file when the two
// disagree.
func (l *Log) keptName(ctx context.Context, name string) (string, error) {
	have, err := l.st.AuditState(ctx, "log")
	if err != nil {
		return "", err
	}
	if name == "" {
		name = have
	}
	switch {
	case name == "":
		return l.st.AuditLogName(ctx)
	case have != name:
		// Another schild.db than the one that wrote this file: go on
		// after the numbers the file holds.
		return name, l.adoptNumbers(ctx, name)
	default:
		// The same log, but schild.db may be older than the file (a
		// backup put back): never draw a number the file holds.
		return name, l.raiseNumbers(ctx, name)
	}
}

// adoptNumbers continues the log of an existing file under another
// schild.db than the one that wrote it: its numbers follow the highest ones
// the file holds.
func (l *Log) adoptNumbers(ctx context.Context, name string) error {
	nums, err := l.highest(ctx, name)
	if err == nil {
		err = l.st.AdoptAuditLog(ctx, name, nums)
	}
	return err
}

// raiseNumbers moves the numbers schild.db keeps up to the ones the file
// holds: a schild.db from a backup next to a newer audit.db draws no id the
// file already holds.
func (l *Log) raiseNumbers(ctx context.Context, name string) error {
	nums, err := l.highest(ctx, name)
	if err == nil {
		err = l.st.RaiseAuditNumbers(ctx, nums)
	}
	return err
}

// finishOpen takes the log name, records it in the file and in schild.db,
// closes the refused entries a process before this one left open, and
// writes the audit.start entry of a new log.
func (l *Log) finishOpen(ctx context.Context, s *openState) error {
	name, err := s.resolveName(ctx, l)
	if err != nil {
		return err
	}
	if _, err := l.db.ExecContext(ctx, `INSERT INTO meta(k, v) VALUES('log', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, name); err != nil {
		return err
	}
	if err := l.st.SetAuditState(ctx, store.AuditHadFile, "1"); err != nil {
		return err
	}
	if err := l.closeOpenRefused(ctx, true); err != nil {
		return err
	}
	if s.reason == "" {
		return nil
	}
	return l.Write(ctx, Entry{Action: "audit.start", Operation: "system:start", Actor: System(), Subject: name,
		After: map[string]any{"reason": s.reason}})
}

// openFile opens audit.db, creates its tables and returns the name of its
// log ("" in a new file).
func openFile(path string) (*sql.DB, string, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, "", err
	}
	if err := f.Close(); err != nil {
		return nil, "", err
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		_ = os.Chmod(p, 0o600)
	}
	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, "", err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(fileSchema); err != nil {
		db.Close()
		return nil, "", err
	}
	var name string
	if err := db.QueryRow(`SELECT v FROM meta WHERE k = 'log'`).Scan(&name); err != nil && !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return nil, "", err
	}
	return db, name, nil
}

// OpenRead opens audit.db for a command on the host next to a running
// gateway: it reads the file and the outbox of st and writes into the
// outbox alone. Without a file it reads the outbox.
func OpenRead(ctx context.Context, st *store.Store, path, node string) (*Log, error) {
	l := ForStore(ctx, st, node)
	l.path = path
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		return nil, err
	}
	l.db = db
	return l, nil
}

// Close closes audit.db.
func (l *Log) Close() error {
	if l == nil || l.db == nil {
		return nil
	}
	return l.db.Close()
}

func (l *Log) now() time.Time {
	if l.opts.Now != nil {
		return l.opts.Now().UTC()
	}
	return time.Now().UTC()
}

// Node is the node name of this log's entries.
func (l *Log) Node() string { return *l.node.Load() }

// Name is the name of the log this node writes.
func (l *Log) Name(ctx context.Context) string {
	n, _ := l.st.AuditLogName(ctx)
	return n
}

// keepDays is audit.keep_days, 0 for unlimited.
func (l *Log) keepDays() int64 {
	if l.opts.KeepDays == nil {
		return 365
	}
	return l.opts.KeepDays()
}

// highest returns the highest number of each letter the file holds of a
// log.
func (l *Log) highest(ctx context.Context, name string) (map[string]int64, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT id FROM entries WHERE id >= ? AND id < ?`, name+"-", name+".")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		_, letter, n := splitID(id)
		out[letter] = max(out[letter], n)
	}
	return out, rows.Err()
}

// splitID splits <log>-<letter>-<number>.
func splitID(id string) (log, letter string, n int64) {
	p := strings.SplitN(id, "-", 3)
	if len(p) != 3 {
		return "", "", 0
	}
	n, _ = strconv.ParseInt(p[2], 10, 64)
	return p[0], p[1], n
}

// SizeBytes is the size of audit.db with its WAL.
func (l *Log) SizeBytes() int64 {
	if l == nil || l.path == "" {
		return 0
	}
	var n int64
	for _, p := range []string{l.path, l.path + "-wal"} {
		if fi, err := os.Stat(p); err == nil {
			n += fi.Size()
		}
	}
	return n
}

// Counters of the log, for the metrics and the status.
type Counters struct {
	// StreamFailed: lines the copy (audit.stream) could not take.
	StreamFailed int64
	// Differing: entries of members with another content under a known id.
	Differing int64
	// Skipped: entries of members that did not pass the check.
	Skipped int64
}

// Counters returns the counters of the log.
func (l *Log) Counters() Counters {
	if l == nil {
		return Counters{}
	}
	return Counters{StreamFailed: l.streamFailed.Load(), Differing: l.differing.Load(), Skipped: l.skipped.Load()}
}
