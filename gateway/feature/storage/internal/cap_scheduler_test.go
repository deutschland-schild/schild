package internal

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// The scheduler: due at the first call, after 600 s, and after a tenth of
// the cap was written.
func TestCapScheduler(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	c := newCapScheduler(s)
	if !c.Due(now, 10) {
		t.Fatal("not due at start")
	}
	c.Ran(now)
	if c.Due(now.Add(599*time.Second), 10) {
		t.Fatal("due before 600 s")
	}
	if !c.Due(now.Add(600*time.Second), 10) {
		t.Fatal("not due after 600 s")
	}
	var rows []*stored_events.EventRow
	for i := 0; i < 400; i++ {
		rows = append(rows, &stored_events.EventRow{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Time: now, Type: "schild.request.evaluated.v1",
			Outcome: "passed", Sampled: true, Body: []byte(strings.Repeat("x", 3000))})
	}
	if err := stored_events.InsertEvents(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	if !c.Due(now.Add(time.Second), 10) {
		t.Fatalf("not due after %d bytes written", s.Written())
	}
	if c.Full(now.Add(time.Second)) || !c.Full(now.Add(600*time.Second)) {
		t.Fatal("full retention due only on the timer")
	}
	if c.Due(now.Add(time.Second), 100) {
		t.Fatal("due with a cap of 100 MB")
	}
}
