package request_ring

import (
	"context"
	"sort"
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// ---------------------------------------------------------------- context

// contextAnchor names the visitor of an event: either a pinned anchor
// (the pin names the visitor) or the record with the event id.
type contextAnchor struct {
	rec     *Rec
	visitor [8]byte
	pinned  bool
	t       int64
}

// contextScan is the state of one Context call: the ring, the caller's
// event and time and the wire bot names.
type contextScan struct {
	r  *Ring
	ev [16]byte
	tm int64
	bn reqring.BotNames
}

// Context answers getRequestContext for an event at t (the event's time):
// the requests of the same visitor from 5 min before to 5 min after it.
// The site strip and sites_affected are added by the caller.
func (r *Ring) Context(ctx context.Context, eventID string, t time.Time, now time.Time) (cr.Context, error) {
	ev, ok := parseUUID(eventID)
	if !ok {
		return cr.Context{}, &reqring.ErrInvalid{Param: "event_id", Msg: "keine Ereignis-ID"}
	}
	if err := r.wait(ctx); err != nil {
		return cr.Context{}, err
	}
	defer r.unlock()
	r.Flush()
	bn := r.bots()
	w := cr.ContextWindow.Milliseconds()
	out := cr.Context{EventID: eventID, State: "expired", From: reqring.FormatMs(t.UnixMilli() - w), To: reqring.FormatMs(t.UnixMilli() + w),
		VisitorRequests: []cr.Record{}, SiteStrip: []cr.StripPoint{}}
	if t.Before(now.Add(-time.Duration(max(r.cfg.KeepHours, r.cfg.PinKeepHours)) * time.Hour)) {
		return out, nil
	}
	cs := &contextScan{r: r, ev: ev, tm: t.UnixMilli(), bn: bn}
	// 1. A pinned context: the anchor names the visitor.
	// 2. Else the record with the event id in the memory ring or the
	// segments around t.
	a := cs.anchor(w)
	if a == nil {
		if o := r.coveredFrom(); o != 0 && cs.tm >= o {
			out.State = "sampled" // left out by sampling or lost to a full writer
		}
		return out, nil
	}
	out.From, out.To = reqring.FormatMs(a.t-w), reqring.FormatMs(a.t+w)
	state, recs := cs.collect(a, w)
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].T < recs[j].T })
	recs = dedupe(recs)
	out.State = state
	cs.fillVisitor(&out, a, recs)
	return out, nil
}

// anchor names the visitor of the event: a pin in the pin files around tm
// (the pin names the visitor), else the record with the event id in the
// memory ring or the segments around tm. nil when the event is gone.
func (cs *contextScan) anchor(w int64) *contextAnchor {
	pinned, visitor, anchorT := cs.pinAnchor(w)
	if pinned {
		return &contextAnchor{visitor: visitor, pinned: true, t: anchorT}
	}
	a := cs.recordAnchor()
	if a == nil {
		return nil
	}
	a.visitor, a.t = a.rec.Visitor, a.rec.T
	return a
}

// pinAnchor looks for a pin of the event in the pin files around tm and
// returns its visitor and time; pinned is false when there is none.
func (cs *contextScan) pinAnchor(w int64) (pinned bool, visitor [8]byte, at int64) {
	for _, f := range cs.r.snapshot(kindPin, cs.tm-2*w, cs.tm+2*w) {
		_ = cs.r.loadAnchors(&f, func(int, *Rec) bool { return !pinned }, func(e [16]byte, v [8]byte, t int64) {
			if e == cs.ev && !pinned {
				pinned, visitor, at = true, v, t
			}
		})
		if pinned {
			break
		}
	}
	return pinned, visitor, at
}

// recordAnchor finds the record with the event id in the memory ring or the
// segments around tm; nil when there is none.
func (cs *contextScan) recordAnchor() *contextAnchor {
	var rec *Rec
	find := func(x *Rec) {
		if rec == nil && x.HasEvent && x.EventID == cs.ev {
			y := *x
			rec = &y
		}
	}
	lo, hi := cs.tm-time.Minute.Milliseconds(), cs.tm+time.Minute.Milliseconds()
	cs.r.mem.scan(lo, hi, find)
	if rec == nil {
		for _, f := range cs.r.snapshot(kindSeg, lo, hi) {
			_ = cs.r.load(&f, func(_ int, x *Rec) bool { find(x); return rec == nil })
			if rec != nil {
				break
			}
		}
	}
	if rec == nil {
		return nil
	}
	return &contextAnchor{rec: rec, t: rec.T}
}

// collect gathers the visitor's records in the window around the anchor:
// from the pin files for a pinned anchor, else from the memory ring (when
// it reaches back far enough) or the segments. It returns the state
// ("complete" or "sampled") and the records.
func (cs *contextScan) collect(a *contextAnchor, w int64) (string, []Rec) {
	from, to := a.t-w, a.t+w+1
	var recs []Rec
	collect := func(x *Rec) {
		if x.Visitor == a.visitor && x.T >= from && x.T < to {
			recs = append(recs, *x)
		}
	}
	state := "complete"
	switch {
	case a.pinned:
		for _, f := range cs.r.snapshot(kindPin, from-w, to+w) {
			_ = cs.r.load(&f, func(_ int, x *Rec) bool { collect(x); return true })
		}
	case cs.r.mem.oldest() != 0 && cs.r.mem.oldest() <= from:
		cs.r.mem.scan(from, to, collect)
	default:
		state = cs.collectSegments(from, to, collect)
	}
	return state, recs
}

// collectSegments collects the visitor's records from the segments of the
// window; any sampled segment downgrades the state to "sampled".
func (cs *contextScan) collectSegments(from, to int64, collect func(*Rec)) string {
	state := "complete"
	for _, f := range cs.r.snapshot(kindSeg, from, to) {
		if f.level > 0 {
			state = "sampled"
		}
		_ = cs.r.load(&f, func(_ int, x *Rec) bool { collect(x); return true })
	}
	return state
}

// fillVisitor counts the visitor summary, the truncated visitor requests
// and the anchor record of the answer.
func (cs *contextScan) fillVisitor(out *cr.Context, a *contextAnchor, recs []Rec) {
	anchorRec := a.rec
	sum := cr.VisitorSummary{}
	for i := range recs {
		x := &recs[i]
		if anchorRec == nil && x.HasEvent && x.EventID == cs.ev {
			y := *x
			anchorRec = &y
		}
		sum.Requests++
		if x.PageView {
			sum.PageViews++
		}
		if x.Status/100 == 2 {
			sum.Status2xx++
		}
		if alert(x) {
			sum.Alerts++
		}
		if len(out.VisitorRequests) < cr.MaxContextRequests {
			out.VisitorRequests = append(out.VisitorRequests, wire(x, cs.bn))
		} else {
			out.Truncated = true
		}
	}
	sum.Pattern = visitorPattern(sum)
	if sum.Requests > 0 {
		out.VisitorSummary = &sum
	}
	if anchorRec != nil {
		rec := wire(anchorRec, cs.bn)
		out.Anchor = &rec
	}
}

// visitorPattern is the alert pattern of the visitor summary.
func visitorPattern(sum cr.VisitorSummary) string {
	switch {
	case sum.Alerts == 0:
		return "no_alert"
	case sum.Alerts == sum.Requests:
		return "alert_only"
	default:
		return "in_session"
	}
}

// dedupe drops repeated records (two overlapping pins of one visitor).
func dedupe(recs []Rec) []Rec {
	if len(recs) < 2 {
		return recs
	}
	out := recs[:1]
	for i := 1; i < len(recs); i++ {
		p, x := &out[len(out)-1], &recs[i]
		if x.T == p.T && x.EventID == p.EventID && x.Path == p.Path && x.Status == p.Status && x.Outcome == p.Outcome && x.BytesOut == p.BytesOut {
			continue
		}
		out = append(out, *x)
	}
	return out
}
