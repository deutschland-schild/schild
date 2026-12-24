package impl

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	events_impl "github.com/deutschland-schild/schild/gateway/internal/feature/events/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

type replayWriter struct {
	*httptest.ResponseRecorder
	flushed func()
}

func (w *replayWriter) Flush() { w.flushed() }

// Inject a burst after the initial high water mark. Live events and replay
// must both use the same path prefix, literal search, CIDR and rule filters.
func TestEventReplayAcrossPages(t *testing.T) {
	for _, backlog := range []int{0, 999, 1000, 1001, 2048, -1} {
		t.Run(fmt.Sprint(backlog), func(t *testing.T) {
			st, err := store.Open(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			s := &DashboardService{store: st, events: events_impl.NewLog(st, "test", nil, nil)}
			row := func(i int) *stored_events.EventRow {
				return &stored_events.EventRow{ID: fmt.Sprintf("e%d", i), Type: "schild.request.evaluated.v1", Path: "/Shop/Ä_20%", IP: "203.0.113.1", Rules: []string{"123"}, Time: time.Now(), Body: []byte("{}")}
			}
			var rows []*stored_events.EventRow
			for i := 0; i <= max(0, backlog); i++ {
				rows = append(rows, row(i))
			}
			if err := stored_events.InsertEvents(t.Context(), st, rows); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, "GET", "/?path=/shop&q=Ä_20%25&ip=203.0.113.0/24&rule=123", nil)
			last := "e0"
			if backlog < 0 {
				last = "unknown"
			}
			req.Header.Set("Last-Event-ID", last)
			firstLive := max(0, backlog) + 1
			end := firstLive + 300
			w := &replayWriter{ResponseRecorder: httptest.NewRecorder()}
			sent := false
			w.flushed = func() {
				if sent {
					if strings.Contains(w.Body.String(), fmt.Sprintf("id: e%d\n", end)) {
						cancel()
					}
					return
				}
				sent = true
				other := row(-1)
				other.Path = "/Shop/ÄX20%"
				burst := []*stored_events.EventRow{other, rows[0]}
				for i := firstLive; i <= end; i++ {
					burst = append(burst, row(i))
				}
				if err := s.events.Ingest(ctx, burst); err != nil {
					t.Fatal(err)
				}
			}
			s.streamEvents(w, req)
			next := 1
			for line := range strings.SplitSeq(w.Body.String(), "\n") {
				if !strings.HasPrefix(line, "id: ") {
					continue
				}
				if want := fmt.Sprintf("id: e%d", next); line != want {
					t.Fatalf("got %q, want %q", line, want)
				}
				next++
			}
			if next != end+1 {
				t.Fatalf("received %d of %d events, status %d", next-1, end, w.Code)
			}
		})
	}
}
