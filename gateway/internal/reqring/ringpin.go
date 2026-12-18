package reqring

import (
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
)

// ---------------------------------------------------------------- pins

// pinWrite keeps the context of an incident or alert unsampled: the
// visitor's requests of the last 5 min from the memory ring and every
// further request of the visitor for 5 min go into the pinned segment of
// the current 10 min, with an anchor for the event. At most MaxPinsPerHour
// per hour.
func (r *Ring) pinWrite(e *Entry, rec *Rec, now time.Time) {
	nowMs := now.UnixMilli()
	p, active := r.pins[rec.Visitor]
	active = active && rec.T <= p.until
	if e.Pin && rec.HasEvent {
		active = r.pinStart(rec, nowMs, p, active)
	}
	if active {
		r.pinRec(rec)
	}
}

// pinStart opens or extends the pinned context of the visitor for an
// incident or alert, writing the visitor's context from the memory ring;
// it reports whether the visitor is now pinned.
func (r *Ring) pinStart(rec *Rec, nowMs int64, p pinState, active bool) bool {
	h := nowMs / 3600_000
	if h != r.pinHour {
		r.pinHour, r.pinCount = h, 0
	}
	if r.pinCount >= MaxPinsPerHour || r.pinSeg(nowMs) == nil {
		return active
	}
	r.pinCount++
	r.pinned.Add(1)
	from := rec.T - cr.ContextWindow.Milliseconds()
	if active && p.until > from {
		from = p.until + 1
	}
	if !active {
		p = pinState{from: from}
	}
	v := rec.Visitor
	if from <= rec.T {
		// Up to and including the millisecond of the alert: a request
		// of the visitor that finished in the same millisecond belongs
		// to the context too. The alert itself is in the memory ring
		// already and is written below.
		var hist []Rec
		r.mem.scan(from, rec.T+1, func(x *Rec) {
			if x.HasEvent && x.EventID == rec.EventID {
				return
			}
			if x.Visitor == v && len(hist) < cr.MaxContextRequests {
				y := *x
				hist = append(hist, y)
			}
		})
		for i := range hist {
			r.pinRec(&hist[i])
		}
	}
	r.pin.anchor(rec.EventID, v, rec.T)
	p.until = max(p.until, rec.T+cr.ContextWindow.Milliseconds())
	r.pins[v] = p
	return true
}

func (r *Ring) pinSeg(nowMs int64) *segWriter {
	slot := nowMs - nowMs%cr.SegmentStep.Milliseconds()
	if r.pin != nil && (r.pin.info.start < slot || r.pin.full()) {
		r.closeSeg(r.pin)
		r.pin = nil
	}
	if r.pin == nil {
		s := r.openSeg(kindPin, slot, 0, r.lastPinStart)
		if s == nil {
			return nil
		}
		r.pin, r.lastPinStart = s, s.info.start
	}
	return r.pin
}

func (r *Ring) pinRec(rec *Rec) {
	if r.pin == nil {
		return
	}
	if err := r.pin.write(rec); err != nil {
		return
	}
	r.noteRec(r.pin, rec.T, rec.Seq)
}

// ---------------------------------------------------------------- served log

// teeBuf is the served log: the requests this node served itself, each with
// a sequence number, for the other nodes of a group (MVP-27). They ask for
// what came after their cursor (Served), so a node that was away catches up
// from where it stopped, as far back as the log reaches.
//
// It is a ring of a fixed number of entries, made once and filled by value:
// Add hands its entry to nobody and stays free of allocations. The strings
// of an entry are memory the request owns; the log keeps them alive, so it
// is bounded by their bytes too.
type teeBuf struct {
	mu  sync.Mutex
	buf []Entry
	// head is the index of the oldest entry held, n how many are held.
	head, n int
	// next is the sequence number the next entry gets; the first is 1.
	next uint64
	// bytes of the strings the entries held reference, at most maxBytes.
	bytes, maxBytes int
}

// entryBytes is what an entry keeps alive beyond its own size.
func entryBytes(e *Entry) int {
	n := len(e.Site) + len(e.Host) + len(e.RawPath) + len(e.Template) + len(e.Referrer) + len(e.UA) + len(e.EventID)
	for i := range e.Rules {
		n += len(e.Rules[i])
	}
	return n
}

func (t *teeBuf) add(e *Entry) uint64 {
	sz := entryBytes(e)
	t.mu.Lock()
	for t.n > 0 && (t.n == len(t.buf) || t.bytes+sz > t.maxBytes) {
		old := &t.buf[t.head]
		t.bytes -= entryBytes(old)
		*old = Entry{}
		t.head = (t.head + 1) % len(t.buf)
		t.n--
	}
	seq := t.next
	slot := &t.buf[(t.head+t.n)%len(t.buf)]
	*slot = *e
	slot.Seq = seq
	t.n++
	t.bytes += sz
	t.next++
	t.mu.Unlock()
	return seq
}

// forgetServed takes the requests of an erased address out of the served
// log, so no node that asks later gets them.
func (r *Ring) forgetServed(ip netip.Addr) {
	t := r.tee.Load()
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < t.n; i++ {
		e := &t.buf[(t.head+i)%len(t.buf)]
		if e.Client.IsValid() && e.Client.Unmap().WithZone("") == ip {
			t.bytes -= entryBytes(e)
			*e = Entry{}
		}
	}
}

// ServedNext is the number the next request this node serves gets: it
// moves whenever the served log grows. 0 without a served log.
func (r *Ring) ServedNext() uint64 {
	t := r.tee.Load()
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.next
}

// ---------------------------------------------------------------- stats

// Stats of the ring (settings page, Prometheus, tests).
type Stats struct {
	Files      int     `json:"files"`
	Bytes      int64   `json:"bytes"`
	MaxBytes   int64   `json:"max_bytes"`
	KeepHours  int     `json:"keep_hours"`
	Written    int64   `json:"written"`
	Dropped    int64   `json:"dropped"`
	Sampled    int64   `json:"sampled_out"`
	Pinned     int64   `json:"pinned"`
	SampleRate float64 `json:"sample_rate"`
	Oldest     int64   `json:"oldest_ms"`
	MemBytes   int     `json:"mem_bytes"`
}

// Stats returns the current figures.
func (r *Ring) Stats() Stats {
	r.mu.Lock()
	s := Stats{Files: len(r.files), Bytes: r.bytes, MaxBytes: r.cfg.MaxBytes, KeepHours: r.cfg.KeepHours, SampleRate: 1}
	for _, f := range r.files {
		if f.kind == kindSeg {
			if s.Oldest == 0 {
				s.Oldest = f.min
			}
			if f.open {
				s.SampleRate = f.rate()
			}
		}
	}
	r.mu.Unlock()
	s.Written, s.Dropped, s.Sampled, s.Pinned = r.written.Load(), r.dropped.Load(), r.sampled.Load(), r.pinned.Load()
	s.MemBytes = r.mem.bytes()
	return s
}

// Dropped is the number of records lost to a full writer channel.
func (r *Ring) Dropped() int64 { return r.dropped.Load() }

// UsedBytes sums the files of a ring directory (disk budget, D38).
func UsedBytes(storagePath string) int64 {
	ents, err := os.ReadDir(filepath.Join(storagePath, Dir))
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range ents {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			n += i.Size()
		}
	}
	return n
}
