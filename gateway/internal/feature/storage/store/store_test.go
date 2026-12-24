package store_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestFilesPrivate: the database and its -wal and -shm files hold visitor
// addresses and are readable by the owner only, also when the database is
// new (SQLite gives -wal and -shm the mode of the database file).
func TestFilesPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "schild.db")
	check := func(s *store.Store) {
		t.Helper()
		if err := stored_events.InsertEvents(context.Background(), s, []*stored_events.EventRow{ev(1, "203.0.113.42", time.Now())}); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{p, p + "-wal", p + "-shm"} {
			st, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			if m := st.Mode().Perm(); m != 0o600 {
				t.Errorf("%s: mode %o, want 600", filepath.Base(f), m)
			}
		}
	}
	s, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	check(s)
	// Files left world-readable (copied in, or another umask) are narrowed.
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	check(s2)
	s.Close()
}

func ev(i int, ip string, t time.Time) *stored_events.EventRow {
	return &stored_events.EventRow{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Time: t, Type: "schild.request.evaluated.v1", IP: ip, Country: "NL",
		ASN: 64500, Method: "GET", Host: "shop.example", Path: fmt.Sprintf("/p/%d", i%3), Status: 200, Outcome: "passed",
		Rules: []string{"930120"}, Body: []byte(fmt.Sprintf(`{"data":{"client":{"ip":%q}}}`, ip))}
}

func TestPrivacyAndRetention(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Add(-8 * 24 * time.Hour)
	rows := []*stored_events.EventRow{ev(1, "203.0.113.42", old), ev(2, "203.0.113.42", now), ev(3, "198.51.100.7", now)}
	rows[1].Incident = "K7QM-4XWD"
	if err := stored_events.InsertEvents(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	_ = stored_events.InsertIncident(ctx, s, &stored_events.Incident{Incident: "K7QM-4XWD", EventID: rows[1].ID, Time: now, IP: "203.0.113.42", Status: "blocked", Sources: []string{"crs"}})
	_ = s.AddAllow(ctx, &store.AllowEntry{IP: "203.0.113.42", Label: "x", Level: "no_block", Expires: "never", CreatedAt: now, Source: "dashboard"})

	sum, err := stored_events.SummarizeIP(ctx, s, "203.0.113.42")
	if err != nil || sum.Events != 2 || len(sum.Incidents) != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	trunc := func(b []byte, short string) []byte { return bytes.ReplaceAll(b, []byte("203.0.113.42"), []byte(short)) }
	res, err := s.ApplyRetention(ctx, now, store.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}, trunc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated != 1 {
		t.Fatalf("truncated %d", res.Truncated)
	}
	e, _ := stored_events.GetEvent(ctx, s, rows[0].ID)
	if e.IP != "203.0.113.0" || bytes.Contains(e.Body, []byte("203.0.113.42")) {
		t.Fatalf("not truncated: %s %s", e.IP, e.Body)
	}
	// Delete keeping incidents: the blocked event stays with a truncated address.
	v0 := s.AllowVersion(ctx)
	del, err := stored_events.DeleteIP(ctx, s, "203.0.113.42", true, trunc)
	if err != nil {
		t.Fatal(err)
	}
	if del.Events != 0 || del.Allowlist != 1 {
		t.Fatalf("%+v", del)
	}
	if s.AllowVersion(ctx) == v0 {
		t.Fatal("allow version not bumped")
	}
	if n, _ := stored_events.CountEvents(ctx, s, stored_events.EventFilter{IP: "203.0.113.42"}); n != 0 {
		t.Fatalf("%d events still hold the address", n)
	}
	inc, _ := stored_events.GetIncident(ctx, s, "K7QM-4XWD")
	if inc.IP != "203.0.113.0" {
		t.Fatal(inc.IP)
	}
	del, err = stored_events.DeleteIP(ctx, s, "198.51.100.7", false, trunc)
	if err != nil || del.Events != 1 {
		t.Fatalf("%+v %v", del, err)
	}
	// Old events go after events_days.
	_ = stored_events.InsertEvents(ctx, s, []*stored_events.EventRow{ev(9, "192.0.2.1", now.Add(-15*24*time.Hour))})
	res, _ = s.ApplyRetention(ctx, now, store.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}, trunc)
	if res.Deleted != 1 {
		t.Fatalf("deleted %d", res.Deleted)
	}
}

func TestSizeCap(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC()
	big := bytes.Repeat([]byte("x"), 8000)
	var rows []*stored_events.EventRow
	for i := 0; i < 3000; i++ {
		e := ev(i, "203.0.113.1", now)
		e.Body = big
		rows = append(rows, e)
	}
	if err := stored_events.InsertEvents(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	if s.SizeBytes() < 20<<20 {
		t.Fatalf("db too small for the test: %d", s.SizeBytes())
	}
	res, err := s.ApplyRetention(ctx, now, store.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: 10, SummariesDays: 90}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.SizeBytes() > 10<<20 || res.DeletedSize == 0 {
		t.Fatalf("size %d after cap, deleted %d", s.SizeBytes(), res.DeletedSize)
	}
	// Newest events are kept.
	if _, err := stored_events.GetEvent(ctx, s, rows[2999].ID); err != nil {
		t.Fatal("newest event deleted")
	}
}

// The agent API call log is a bounded ring, and the size cap trims it
// before any event.
func TestAgentCallLogNeverPushesOutEvents(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var rows []*stored_events.EventRow
	for i := 0; i < 50; i++ {
		rows = append(rows, ev(i, "203.0.113.1", now))
	}
	if err := stored_events.InsertEvents(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	// Twice the ring of successful calls with large fields.
	batch := make([]store.AgentCall, 0, 1000)
	for i := 0; i < 2*store.AgentCallsMax; i++ {
		batch = append(batch, store.AgentCall{TokenID: "tok_test", Time: now, Op: "getMonitoringNow" + strings.Repeat("x", 100), Status: 200, Rows: 1, Bytes: 1000})
		if len(batch) == cap(batch) {
			if err := s.LogAgentCalls(ctx, batch); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	var n int
	_ = s.DB().QueryRow(`SELECT COUNT(*) FROM agent_calls`).Scan(&n)
	if n != store.AgentCallsMax {
		t.Fatalf("call log has %d rows, want the ring of %d", n, store.AgentCallsMax)
	}
	// A size cap below the call log: the call log is trimmed (at most its
	// older half per pass, never wiped, ADR-0011), the events stay.
	s.Checkpoint(ctx)
	size := s.SizeBytes()
	res, err := s.ApplyRetention(ctx, now, store.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: int(size>>20) - 2, SummariesDays: 90}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeletedSize != 0 {
		t.Fatalf("size cap deleted %d events while the call log had rows", res.DeletedSize)
	}
	for _, e := range rows {
		if _, err := stored_events.GetEvent(ctx, s, e.ID); err != nil {
			t.Fatalf("event %s deleted", e.ID)
		}
	}
	_ = s.DB().QueryRow(`SELECT COUNT(*) FROM agent_calls`).Scan(&n)
	if n == store.AgentCallsMax || n < store.AgentCallsMax/2 {
		t.Fatalf("call log has %d rows after the pass, want trimmed to at least its newer half", n)
	}
	if res.Cap == nil || res.Cap.Calls != store.AgentCallsMax-n {
		t.Fatalf("cap result %+v", res.Cap)
	}
	// The newest call survives.
	var newest int64
	_ = s.DB().QueryRow(`SELECT MAX(seq) FROM agent_calls`).Scan(&newest)
	if newest == 0 {
		t.Fatal("newest call deleted")
	}
}

func TestUsersSessions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if s.HasUsers(ctx) {
		t.Fatal("fresh db has users")
	}
	if err := s.CreateFirstUser(ctx, store.User{Name: "admin", Hash: "h", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateFirstUser(ctx, store.User{Name: "evil", Hash: "h", Role: "admin"}); err == nil {
		t.Fatal("second first user must fail")
	}
	now := time.Now()
	_ = s.CreateSession(ctx, store.Session{TokenHash: "t", User: "admin", CSRF: "c", Created: now, Expires: now.Add(time.Hour)})
	if _, err := s.GetSession(ctx, "t", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "t", now.Add(2*time.Hour)); err != store.ErrNotFound {
		t.Fatal("expired session returned")
	}
	_ = s.SetPassword(ctx, "admin", "h2")
	if _, err := s.GetSession(ctx, "t", now); err != store.ErrNotFound {
		t.Fatal("password change must end sessions")
	}
}
