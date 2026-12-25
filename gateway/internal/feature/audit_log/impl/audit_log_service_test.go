package impl

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	audit_log_config "github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

func newTestState() *AuditLogState {
	return NewAuditLogState(audit_log_config.AuditLogConfig{}, modules.SchildCore{Log: slog.New(slog.DiscardHandler), Settings: gateway_settings.GatewaySettings{NodeName: "gw-1"}})
}

// serviceOf is the audit log of one config on state, loaded and not started.
func serviceOf(t *testing.T, state *AuditLogState, database *store.Store, dataDir string) *AuditLogService {
	t.Helper()
	s := NewAuditLogService(audit_log_config.AuditLogConfig{}, state, dataDir)
	if err := test_config.Load(t, s, test_config.Storage(database)); err != nil {
		t.Fatal(err)
	}
	return s
}

func entriesOf(t *testing.T, l *Log, action string) []map[string]any {
	t.Helper()
	entries, _, err := l.List(t.Context(), audit_log.Filter{Action: action}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// A reload keeps the log open: what a request on the replaced config writes afterwards is in
// it, and only the last Stop closes audit.db.
func TestAReloadKeepsOneAuditLog(t *testing.T) {
	state, database, dir := newTestState(), openTestStore(t), t.TempDir()
	before := serviceOf(t, state, database, dir)
	before.Start()
	after := serviceOf(t, state, database, dir)
	after.Start()
	before.Stop()
	if err := before.Write(t.Context(), allow("al_1", "203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if n := len(entriesOf(t, after.Log, "allowlist.add")); n != 1 {
		t.Errorf("%d entries of the replaced config, want 1", n)
	}
	if n := len(entriesOf(t, after.Log, "audit.start")); n != 1 {
		t.Errorf("%d logs were started, want one", n)
	}
	after.Stop()
	if err := state.db.PingContext(t.Context()); err == nil {
		t.Error("audit.db is open after the last config")
	}
	if n, _, err := outbox.CountWaiting(context.Background(), database); err != nil || n != 0 {
		t.Errorf("%d entries wait after the last move (%v)", n, err)
	}
}

// A config that was refused never starts. Its Stop must not close the log of the one that runs.
func TestARefusedConfigDoesNotCloseTheAuditLog(t *testing.T) {
	state, database, dir := newTestState(), openTestStore(t), t.TempDir()
	running, refused := serviceOf(t, state, database, dir), serviceOf(t, state, database, dir)
	running.Start()
	refused.Stop()
	if err := state.db.PingContext(t.Context()); err != nil {
		t.Errorf("audit.db after the refused config: %v", err)
	}
	running.Stop()
}

// The entry names the keys that changed and none of their values.
func TestAnAppliedConfigIsRecordedOnce(t *testing.T) {
	l := serviceOf(t, newTestState(), openTestStore(t), t.TempDir())
	defer l.Destruct()
	apply := func(content string) {
		t.Helper()
		if err := l.RecordAppliedConfig(t.Context(), modules.AppliedConfig{Content: []byte(`{"apps":{"schild":` + content + `}}`)}); err != nil {
			t.Fatal(err)
		}
	}
	apply(`{"node_name":"gw-1","modules":{"geo":{"db_path":"/var/lib/secret-place"}}}`)
	apply(`{"modules":{"geo":{"db_path":"/var/lib/secret-place"}},"node_name":"gw-1"}`)
	if n := len(entriesOf(t, l.Log, "config.apply")); n != 1 {
		t.Fatalf("%d entries for one config, want 1", n)
	}
	apply(`{"node_name":"gw-1","modules":{"geo":{"db_path":"/var/lib/other-place"}}}`)
	entries := entriesOf(t, l.Log, "config.apply")
	if len(entries) != 2 || entries[0]["operation"] != "config:caddyfile" {
		t.Fatalf("entries after a change: %v", entries)
	}
	raw, err := marshal(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "/geo/db_path") || strings.Contains(string(raw), "/node_name") || strings.Contains(string(raw), "-place") {
		t.Errorf("the entry names not just the key that changed: %s", raw)
	}
}

// Once keeps its word over a restart, and a try that fails counts for nothing.
func TestOnceWritesAnEntryOneTimeForAKey(t *testing.T) {
	database := openTestStore(t)
	l := serviceOf(t, newTestState(), database, t.TempDir())
	defer l.Destruct()
	broken := func(context.Context) ([]audit_log.AuditEntry, error) { return nil, store.ErrNotFound }
	first := func(context.Context) ([]audit_log.AuditEntry, error) {
		return []audit_log.AuditEntry{allow("al_1", "203.0.113.7")}, nil
	}
	if err := l.Once(t.Context(), "key", broken); err != store.ErrNotFound {
		t.Errorf("a try that fails: %v", err)
	}
	for range 2 {
		if err := l.Once(t.Context(), "key", first); err != nil {
			t.Fatal(err)
		}
	}
	again := outbox.ForStore(t.Context(), database, "gw-1")
	if err := again.Once(t.Context(), "key", first); err != nil {
		t.Fatal(err)
	}
	if n := len(entriesOf(t, l.Log, "allowlist.add")); n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
}

// Without the module a change is made, and its error comes back as it is.
func TestNoAuditLogMakesTheChange(t *testing.T) {
	ctx := audit_log.WithOrigin(t.Context(), audit_log.Origin{Operation: "dashboard:updateSettings", Actor: audit_log.Dashboard("admin", "0a1b2c3d")})
	noAuditLog := audit_log.NoAuditLog(openTestStore(t))
	made := 0
	change := func(context.Context) error { made++; return store.ErrNotFound }
	if err := noAuditLog.Change(ctx, audit_log.One("settings.set", "", "", nil, nil), change); err != store.ErrNotFound {
		t.Errorf("Change: %v", err)
	}
	err := noAuditLog.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		rec.Add(allow("al_1", "203.0.113.7"))
		return change(ctx)
	})
	if err != store.ErrNotFound || made != 2 {
		t.Errorf("Tx: %v, %d changes made, want 2", err, made)
	}
	if ok, _ := noAuditLog.BudgetLeft("token"); !ok {
		t.Error("a token may change nothing")
	}
}

// A change of several writes is one transaction without the module too: when the second write
// fails, the first is gone.
func TestNoAuditLogRollsTheChangeBack(t *testing.T) {
	database := openTestStore(t)
	noAuditLog := audit_log.NoAuditLog(database)
	ctx := audit_log.WithOrigin(t.Context(), audit_log.Origin{Operation: "dashboard:updateSettings", Actor: audit_log.Dashboard("admin", "0a1b2c3d")})
	refused := func(ctx context.Context) error {
		if err := database.Put(ctx, "first", []byte("1")); err != nil {
			return err
		}
		return store.ErrNotFound
	}
	made := func(ctx context.Context) error { return database.Put(ctx, "first", []byte("1")) }
	for name, run := range map[string]func(write func(ctx context.Context) error) error{
		"Tx": func(write func(ctx context.Context) error) error {
			return noAuditLog.Tx(ctx, func(ctx context.Context, _ *audit_log.Rec) error { return write(ctx) })
		},
		"Change": func(write func(ctx context.Context) error) error {
			return noAuditLog.Change(ctx, audit_log.One("settings.set", "", "", nil, nil), write)
		},
	} {
		if err := run(refused); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %v, want the error of the second write", name, err)
		}
		if value, err := database.Get(t.Context(), "first"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: the first write stayed: %q, %v", name, value, err)
		}
		if err := run(made); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := database.Get(t.Context(), "first"); err != nil {
			t.Errorf("%s: a change that is made is not stored: %v", name, err)
		}
		if err := database.Delete(t.Context(), "first"); err != nil {
			t.Fatal(err)
		}
	}
}

// A reload changes how long entries are kept, once the new config runs.
func TestReloadChangesKeepDays(t *testing.T) {
	state, database, dir := newTestState(), openTestStore(t), t.TempDir()
	first := serviceOf(t, state, database, dir)
	first.Start()
	if days := state.Keeps(); days != 365 {
		t.Errorf("%d days without a setting", days)
	}
	next := NewAuditLogService(audit_log_config.AuditLogConfig{KeepDays: 14.0}, state, dir)
	if days := state.Keeps(); days != 365 {
		t.Errorf("%d days, and the new config does not run yet", days)
	}
	next.Start()
	first.Stop()
	if days := state.Keeps(); days != 14 {
		t.Errorf("%d days after the reload", days)
	}
	next.Stop()
}
