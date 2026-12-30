package stored_events

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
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

func ev(i int, ip string, t time.Time) *EventRow {
	return &EventRow{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Time: t, Type: "schild.request.evaluated.v1", IP: ip, Country: "NL",
		ASN: 64500, Method: "GET", Host: "shop.example", Path: fmt.Sprintf("/p/%d", i%3), Status: 200, Outcome: "passed",
		Rules: []string{"930120"}, Body: []byte(fmt.Sprintf(`{"data":{"client":{"ip":%q}}}`, ip))}
}

func TestEventsListFilterCursor(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var rows []*EventRow
	for i := 1; i <= 25; i++ {
		ip := "203.0.113.42"
		if i%2 == 0 {
			ip = "198.51.100.7"
		}
		rows = append(rows, ev(i, ip, now.Add(time.Duration(i)*time.Second)))
	}
	rows[3].Incident = decisions.IncidentOfRecord("K7QM-4XWD")
	rows[3].Outcome = "blocked"
	if err := InsertEvents(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	// Paging through everything returns every row exactly once, newest first.
	seen := map[string]bool{}
	var cursor int64
	pages := 0
	for {
		page, next, err := ListEvents(ctx, s, EventFilter{}, cursor, 10)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range page {
			if seen[e.ID] {
				t.Fatal("duplicate across pages")
			}
			seen[e.ID] = true
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	if len(seen) != 25 || pages != 3 {
		t.Fatalf("got %d rows in %d pages", len(seen), pages)
	}
	for f, want := range map[string]EventFilter{
		"13": {IP: "203.0.113.42"},
		"12": {IP: "198.51.100.0/24"},
		"1":  {Outcome: "blocked"},
		"25": {Rule: "930120"},
		"8":  {Path: "/p/0"},
		"0":  {Rule: "93012"},
	} {
		rows, _, err := ListEvents(ctx, s, want, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(len(rows)) != f {
			t.Errorf("filter %+v: got %d want %s", want, len(rows), f)
		}
	}
	if _, _, err := ListEvents(ctx, s, EventFilter{IP: "not-an-ip"}, 0, 10); err == nil {
		t.Fatal("invalid ip filter must fail")
	}
	after, err := EventsAfter(ctx, s, EventFilter{}, rows[20].Seq, rows[len(rows)-1].Seq, 100)
	if err != nil || len(after) != 4 {
		t.Fatalf("after: %d %v", len(after), err)
	}
	got, err := GetEvent(ctx, s, rows[0].ID)
	if err != nil || got.IP != "203.0.113.42" {
		t.Fatal(err)
	}
	if _, err := GetEvent(ctx, s, "nope"); err != store.ErrNotFound {
		t.Fatal(err)
	}
}
