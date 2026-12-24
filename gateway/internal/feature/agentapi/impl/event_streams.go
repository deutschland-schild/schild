package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// eventStreams counts the open calls of /events/stream.
type eventStreams struct {
	mu   sync.Mutex
	open int
}

// maxEventStreamSubscribers caps open /events/stream SSE connections.
const maxEventStreamSubscribers = 16

// eventStreamWriteTimeout bounds each SSE write+flush so a half-open or stalled
// connection (e.g. a dropped SSH tunnel) cannot hold a subscriber slot forever.
const eventStreamWriteTimeout = 10 * time.Second

// eventStreamPageSize is the batch size read from the event store per SSE catch-up turn.
const eventStreamPageSize = 128

func (e *eventStreams) acquire() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.open >= maxEventStreamSubscribers {
		return false
	}
	e.open++
	return true
}

func (e *eventStreams) release() {
	e.mu.Lock()
	e.open--
	e.mu.Unlock()
}

// streamEvents streams filtered live AgentEvent objects over SSE.
func (s *AgentAPIService) streamEvents(w http.ResponseWriter, r *http.Request) {
	f, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	lastID := r.Header.Get("Last-Event-ID")
	if lastID != "" && !uuidPattern.MatchString(lastID) {
		writeInvalidParameter(w, "Last-Event-ID", "UUID v4")
		return
	}
	if s.eventLog == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Live event streaming is not available on this gateway.")
		return
	}
	if !s.eventStreams.acquire() {
		w.Header().Set("Retry-After", "5")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many concurrent event stream subscribers.")
		return
	}
	defer s.eventStreams.release()

	ctx := r.Context()
	changed, unsubscribe := s.eventLog.Subscribe()
	defer unsubscribe()

	through, err := stored_events.MaxSeq(ctx, s.store)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "")
		return
	}
	cursor, err := s.resolveStreamCursor(ctx, lastID, through)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "")
		return
	}

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if !writeSSELine(w, rc, "retry: 3000\n\n") {
		return
	}

	every := s.streamCheck
	if every <= 0 {
		every = streamRecheck
	}
	keep := time.NewTicker(every)
	defer keep.Stop()

	storeFilter := stored_events.EventFilter{Type: f.typ, Outcome: f.outcome, Site: f.site}
	for {
		select {
		case <-ctx.Done():
			return
		case <-keep.C:
			if !writeSSELine(w, rc, ": keep-alive\n\n") {
				return
			}
		default:
		}
		if cursor < through {
			cursor, ok = s.flushStreamPage(ctx, w, rc, f, storeFilter, cursor, through)
			if !ok {
				return
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-keep.C:
			if !writeSSELine(w, rc, ": keep-alive\n\n") {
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

func (s *AgentAPIService) resolveStreamCursor(ctx context.Context, lastID string, through int64) (int64, error) {
	if lastID == "" {
		return through, nil
	}
	e, err := stored_events.GetEvent(ctx, s.store, lastID)
	if errors.Is(err, store.ErrNotFound) {
		return through, nil
	}
	if err != nil {
		return 0, err
	}
	cursor := e.Seq
	// Cap replay to the newest 1000 sequence numbers when Last-Event-ID is very old.
	if through-cursor > 1000 {
		cursor = through - 1000
	}
	return cursor, nil
}

func (s *AgentAPIService) flushStreamPage(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, f agentEventFilter, storeFilter stored_events.EventFilter, cursor, through int64) (int64, bool) {
	rows, err := stored_events.EventsAfter(ctx, s.store, storeFilter, cursor, through, eventStreamPageSize)
	if err != nil {
		return cursor, false
	}
	wrote := false
	_ = rc.SetWriteDeadline(time.Now().Add(eventStreamWriteTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	for _, row := range rows {
		cursor = row.Seq
		if ctx.Err() != nil {
			return cursor, false
		}
		if !f.matchesRow(row) {
			continue
		}
		ev := s.event(row, false)
		if !f.matchesEvent(ev) {
			continue
		}
		if !writeAgentSSEEvent(w, ev) {
			return cursor, false
		}
		wrote = true
	}
	if len(rows) < eventStreamPageSize {
		cursor = through
	}
	if wrote {
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return cursor, false
		}
	}
	return cursor, true
}

func writeAgentSSEEvent(w http.ResponseWriter, ev contractapi.Event) bool {
	b, err := json.Marshal(ev)
	if err != nil {
		return true
	}
	if _, err := fmt.Fprintf(w, "id: %s\nevent: event\ndata: %s\n\n", ev.ID, b); err != nil {
		return false
	}
	return true
}

// writeSSEFlush bounds fn + Flush with eventStreamWriteTimeout and clears the
// write deadline afterwards so idle periods between keep-alives are unaffected.
func writeSSEFlush(rc *http.ResponseController, fn func() error) bool {
	_ = rc.SetWriteDeadline(time.Now().Add(eventStreamWriteTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if err := fn(); err != nil {
		return false
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	return true
}

func writeSSELine(w http.ResponseWriter, rc *http.ResponseController, line string) bool {
	return writeSSEFlush(rc, func() error {
		_, err := w.Write([]byte(line))
		return err
	})
}
