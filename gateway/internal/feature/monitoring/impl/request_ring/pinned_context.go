package request_ring

import (
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// pinnedSpan is the time in which all requests of a visitor are kept (unix ms).
type pinnedSpan struct{ from, until int64 }

// keepContext keeps the context of an incident or alert unsampled: the
// visitor's requests of the last 5 min from the memory ring and every
// further request of the visitor for 5 min go into the pinned segment of
// the current 10 min, with an anchor for the event. At most maxPinsPerHour
// per hour.
func (r *RequestRing) keepContext(e *reqring.RequestEntry, rec *ringRecord, now time.Time) {
	nowMs := now.UnixMilli()
	p, active := r.pinnedVisitors[rec.Visitor]
	active = active && rec.T <= p.until
	if e.Pin && rec.HasEvent {
		active = r.startPin(rec, nowMs, p, active)
	}
	if active {
		r.writePinned(rec)
	}
}

// startPin opens or extends the pinned context of the visitor for an
// incident or alert, writing the visitor's context from the memory ring;
// it reports whether the visitor is now pinned.
func (r *RequestRing) startPin(rec *ringRecord, nowMs int64, p pinnedSpan, active bool) bool {
	h := nowMs / 3600_000
	if h != r.pinHour {
		r.pinHour, r.pinCount = h, 0
	}
	if r.pinCount >= maxPinsPerHour || r.pinnedSegment(nowMs) == nil {
		return active
	}
	r.pinCount++
	r.pinned.Add(1)
	from := rec.T - cr.ContextWindow.Milliseconds()
	if active && p.until > from {
		from = p.until + 1
	}
	if !active {
		p = pinnedSpan{from: from}
	}
	v := rec.Visitor
	if from <= rec.T {
		// Up to and including the millisecond of the alert: a request
		// of the visitor that finished in the same millisecond belongs
		// to the context too. The alert itself is in the memory ring
		// already and is written below.
		var hist []ringRecord
		r.memory.scan(from, rec.T+1, func(x *ringRecord) {
			if x.HasEvent && x.EventID == rec.EventID {
				return
			}
			if x.Visitor == v && len(hist) < cr.MaxContextRequests {
				y := *x
				hist = append(hist, y)
			}
		})
		for i := range hist {
			r.writePinned(&hist[i])
		}
	}
	r.openPinned.anchor(rec.EventID, v, rec.T)
	p.until = max(p.until, rec.T+cr.ContextWindow.Milliseconds())
	r.pinnedVisitors[v] = p
	return true
}

func (r *RequestRing) pinnedSegment(nowMs int64) *segmentWriter {
	slot := nowMs - nowMs%cr.SegmentStep.Milliseconds()
	if r.openPinned != nil && (r.openPinned.info.start < slot || r.openPinned.full()) {
		r.closeSegment(r.openPinned)
		r.openPinned = nil
	}
	if r.openPinned == nil {
		if r.openPinned = r.openSegment(kindPinned, slot, 0); r.openPinned == nil {
			return nil
		}
	}
	return r.openPinned
}

func (r *RequestRing) writePinned(rec *ringRecord) {
	if r.openPinned == nil {
		return
	}
	if err := r.openPinned.write(rec); err != nil {
		return
	}
	r.noteRecord(r.openPinned, rec.T, rec.Seq)
}
