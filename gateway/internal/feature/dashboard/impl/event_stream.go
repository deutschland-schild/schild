package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func (s *DashboardService) streamEvents(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := q.eventFilter()
	f.Site = s.siteParam(q)
	if q.failed(w) {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		s.internal(w, errNoFlush)
		return
	}
	ctx := r.Context()
	// Subscribe first so a commit during the initial read wakes us up.
	var changed <-chan struct{}
	if s.events != nil {
		var unsubscribe func()
		changed, unsubscribe = s.events.Subscribe()
		defer unsubscribe()
	}
	through, err := stored_events.MaxSeq(ctx, s.store)
	if err != nil {
		s.internal(w, err)
		return
	}
	cursor, err := s.streamCursor(ctx, r, through)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeStreamHead(w, fl)
	every := s.streamCheckInterval
	if every <= 0 {
		every = 15 * time.Second
	}
	keep := time.NewTicker(every)
	defer keep.Stop()
	heartbeat := func() bool { return s.writeHeartbeat(w, fl, r) }
	// Read each committed range with the same SQL filter as the history.
	// A ticker check between pages keeps session checks active during replay.
	const pageSize = 128
	for {
		if !pumpStreamTick(ctx, keep, heartbeat) {
			return
		}
		if cursor < through {
			var ok bool
			if through, cursor, ok = s.replayEvents(ctx, w, fl, f, cursor, through, pageSize); !ok {
				return
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.stopping:
			return
		case <-keep.C:
			if !heartbeat() {
				return
			}
		case <-changed:
			through, err = stored_events.MaxSeq(ctx, s.store)
			if err != nil {
				return
			}
		}
	}
}

// streamCursor resolves the resume position from the Last-Event-ID header,
// falling back to the current head when the event is unknown or too long.
func (s *DashboardService) streamCursor(ctx context.Context, r *http.Request, through int64) (int64, error) {
	if last := r.Header.Get("Last-Event-ID"); last != "" && len(last) <= 64 {
		e, err := stored_events.GetEvent(ctx, s.store, last)
		switch {
		case err == nil:
			return e.Seq, nil
		case !errors.Is(err, store.ErrNotFound):
			return 0, err
		}
	}
	return through, nil
}

func writeStreamHead(w http.ResponseWriter, fl http.Flusher) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	_, _ = w.Write([]byte("retry: 3000\n\n"))
	fl.Flush()
}

// writeHeartbeat reports false when the session ended or the write failed.
func (s *DashboardService) writeHeartbeat(w http.ResponseWriter, fl http.Flusher, r *http.Request) bool {
	if s.currentSession(r) == nil {
		return false
	}
	if _, err := w.Write([]byte(": keep-alive\n\n")); err != nil {
		return false
	}
	fl.Flush()
	return true
}

// pumpStreamTick serves the non-blocking ticker check at the top of the loop
// and reports false when the stream must end.
func pumpStreamTick(ctx context.Context, keep *time.Ticker, heartbeat func() bool) bool {
	select {
	case <-ctx.Done():
		return false
	case <-keep.C:
		return heartbeat()
	default:
		return true
	}
}

// replayEvents pages through committed events up to through. It returns the
// advanced head, the new cursor and false when the stream must end.
func (s *DashboardService) replayEvents(ctx context.Context, w http.ResponseWriter, fl http.Flusher, f stored_events.EventFilter,
	cursor, through int64, pageSize int) (int64, int64, bool) {
	rows, err := stored_events.EventsAfter(ctx, s.store, f, cursor, through, pageSize)
	if err != nil {
		return through, cursor, false
	}
	for _, row := range rows {
		if ctx.Err() != nil || !writeEvent(w, row) {
			return through, cursor, false
		}
		cursor = row.Seq
	}
	if len(rows) < pageSize {
		cursor = through
	}
	if len(rows) > 0 {
		fl.Flush()
	}
	return through, cursor, true
}

func writeEvent(w http.ResponseWriter, row *stored_events.EventRow) bool {
	b, err := json.Marshal(eventSummaryOf(row))
	if err != nil {
		return true
	}
	if _, err := w.Write([]byte("id: " + row.ID + "\ndata: ")); err != nil {
		return false
	}
	if _, err := w.Write(b); err != nil {
		return false
	}
	_, err = w.Write([]byte("\n\n"))
	return err == nil
}

var errNoFlush = errors.New("dashboard: response writer cannot flush")
