package request_ring

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// The served log on disk (ADR-0010). A node of a group numbers every
// request it serves itself (RequestEntry.Seq). The newest are held in memory
// (servedLog); all of them are in the segments, as long as the ring keeps
// those. Another node asks for what came after its cursor (Served) and so
// catches up on everything it missed, however long it was away and whether
// or not this node restarted meanwhile.
//
// Two small files in the ring directory keep what has to survive a start:
//
//	served.seq   "v1 <epoch> <next> <floor>": the name of this run of
//	             numbers, the next number, and the highest number in a
//	             segment that retention or the cap deleted
//	served.idx   "<file> <min> <max>" per closed segment: its range of
//	             numbers, so an answer opens only the files it needs

const (
	servedSeqFile = "served.seq"
	servedIdxFile = "served.idx"
	// servedJump is added to the stored number at a start: the file is
	// written once a second, and a number must never be handed out twice.
	servedJump = 1 << 20
)

// servedLog has the requests this node served itself, each with a sequence number, for the other nodes of a group (ADR-0010). They ask for
// what came after their cursor (Served), so a node that was away catches up
// from where it stopped, as far back as the log reaches.
//
// It is a ring of a fixed number of entries, made once and filled by value:
// Add hands its entry to nobody and stays free of allocations. The strings
// of an entry are memory the request owns; the log keeps them alive, so it
// is bounded by their bytes too.
type servedLog struct {
	mu  sync.Mutex
	buf []reqring.RequestEntry
	// head is the index of the oldest entry held, n how many are held.
	head, n int
	// next is the sequence number the next entry gets; the first is 1.
	next uint64
	// bytes of the strings the entries held reference, at most maxBytes.
	bytes, maxBytes int
}

// servedLogFiles is what served.seq and served.idx hold.
type servedLogFiles struct {
	// file guards epoch, next and what was last written.
	file       sync.Mutex
	epoch      string
	next       uint64 // as read at the start (0: no file)
	saved      uint64
	savedFloor uint64
	// floor: numbers up to it may be gone with a deleted segment.
	floor atomic.Uint64
	// dirty: the ranges of the closed files changed.
	dirty atomic.Bool
	// scan: one answer from disk at a time.
	scan sync.Mutex
}

// entryBytes is what an entry keeps alive beyond its own size.
func entryBytes(e *reqring.RequestEntry) int {
	n := len(e.Site) + len(e.Host) + len(e.RawPath) + len(e.Template) + len(e.Referrer) + len(e.UA) + len(e.EventID)
	for i := range e.Rules {
		n += len(e.Rules[i])
	}
	return n
}

func (t *servedLog) add(e *reqring.RequestEntry) uint64 {
	sz := entryBytes(e)
	t.mu.Lock()
	for t.n > 0 && (t.n == len(t.buf) || t.bytes+sz > t.maxBytes) {
		old := &t.buf[t.head]
		t.bytes -= entryBytes(old)
		*old = reqring.RequestEntry{}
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

// left notes that a file was deleted (under RequestRing.filesLock).
func (s *servedLogFiles) left(f *segmentFile) {
	if f.kind == kindSampled && f.seqMax > s.floor.Load() {
		s.floor.Store(f.seqMax)
	}
	s.dirty.Store(true)
}

func (f *segmentFile) servedIndexName() string { return segmentFileName(f.kind, f.start, "") }

// loadServedIndex reads served.seq and served.idx at the start. A file the index
// does not name stays unknown and is read when an answer first needs it.
func (r *RequestRing) loadServedIndex() {
	s := &r.servedFiles
	if b, err := os.ReadFile(filepath.Join(r.dir, servedSeqFile)); err == nil {
		f := strings.Fields(string(b))
		if len(f) == 4 && f[0] == "v1" && len(f[1]) == 32 {
			next, e1 := strconv.ParseUint(f[2], 10, 64)
			floor, e2 := strconv.ParseUint(f[3], 10, 64)
			if _, e3 := hex.DecodeString(f[1]); e1 == nil && e2 == nil && e3 == nil && next > 0 {
				s.epoch, s.next = f[1], next
				s.floor.Store(floor)
				s.savedFloor = floor
			}
		}
	}
	fh, err := os.Open(filepath.Join(r.dir, servedIdxFile))
	if err != nil {
		return
	}
	defer fh.Close()
	ranges := map[string][2]uint64{}
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			continue
		}
		mn, e1 := strconv.ParseUint(f[1], 10, 64)
		mx, e2 := strconv.ParseUint(f[2], 10, 64)
		if e1 == nil && e2 == nil && mn <= mx {
			ranges[f[0]] = [2]uint64{mn, mx}
		}
	}
	for _, f := range r.files {
		if rg, ok := ranges[f.servedIndexName()]; ok {
			f.seqMin, f.seqMax, f.seqKnown = rg[0], rg[1], true
		}
	}
}

// Tee makes Add number every request of this node and keep a copy in the
// served log: the newest max entries whose strings fit maxBytes. A single
// gateway keeps none. The numbers go on where the last run stopped, with a
// jump, so none is handed out twice.
func (r *RequestRing) Tee(max, maxBytes int) {
	s := &r.servedFiles
	s.file.Lock()
	next := uint64(1)
	if s.epoch != "" {
		next = s.next + servedJump
	} else {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		s.epoch = hex.EncodeToString(b[:])
		// Segments that hold numbers without the file that counts them (it
		// was removed): go on above them.
		r.filesLock.Lock()
		for _, f := range r.files {
			if f.seqMax >= next {
				next = f.seqMax + servedJump
			}
		}
		r.filesLock.Unlock()
	}
	s.next = next
	s.file.Unlock()
	r.servedLog.Store(&servedLog{buf: make([]reqring.RequestEntry, max), maxBytes: maxBytes, next: next})
	r.saveServed()
}

// ServedEpoch names the run of numbers of the served log: it stays the
// same over restarts and changes only when the ring directory is new.
// Empty without a served log.
func (r *RequestRing) ServedEpoch() string {
	r.servedFiles.file.Lock()
	defer r.servedFiles.file.Unlock()
	if r.servedLog.Load() == nil {
		return ""
	}
	return r.servedFiles.epoch
}

// ServedNext is the number the next request this node serves gets: it
// moves whenever the served log grows. 0 without a served log.
func (r *RequestRing) ServedNext() uint64 {
	t := r.servedLog.Load()
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.next
}

// forgetServed takes the requests of an erased address out of the served
// log, so no node that asks later gets them.
func (r *RequestRing) forgetServed(ip netip.Addr) {
	t := r.servedLog.Load()
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < t.n; i++ {
		e := &t.buf[(t.head+i)%len(t.buf)]
		if e.Client.IsValid() && e.Client.Unmap().WithZone("") == ip {
			t.bytes -= entryBytes(e)
			*e = reqring.RequestEntry{}
		}
	}
}

// saveServed writes the next number and, when they changed, the ranges of
// the closed files (writer tick, Tee, close). Errors are logged and tried
// again with the next tick.
func (r *RequestRing) saveServed() {
	t := r.servedLog.Load()
	if t == nil {
		return
	}
	s := &r.servedFiles
	t.mu.Lock()
	next := t.next
	t.mu.Unlock()
	s.file.Lock()
	defer s.file.Unlock()
	if floor := s.floor.Load(); next != s.saved || floor != s.savedFloor {
		if err := replaceSmallFile(filepath.Join(r.dir, servedSeqFile), fmt.Sprintf("v1 %s %d %d\n", s.epoch, next, floor)); err != nil {
			r.logs.Warn(r.cfg.Log, "request ring: cannot write the number of the served log", "err", err)
		} else {
			s.saved, s.savedFloor = next, floor
		}
	}
	if !s.dirty.Swap(false) {
		return
	}
	var b strings.Builder
	r.filesLock.Lock()
	for _, f := range r.files {
		if !f.open && f.seqKnown && !f.gone {
			fmt.Fprintf(&b, "%s %d %d\n", f.servedIndexName(), f.seqMin, f.seqMax)
		}
	}
	r.filesLock.Unlock()
	if err := replaceSmallFile(filepath.Join(r.dir, servedIdxFile), b.String()); err != nil {
		s.dirty.Store(true)
		r.logs.Warn(r.cfg.Log, "request ring: cannot write the index of the served log", "err", err)
	}
}

// replaceSmallFile replaces a small file through a temp file.
func replaceSmallFile(path, text string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Served returns the requests of this node after the number after, oldest
// first, at most limit entries and about maxBytes of strings. They come
// from the log in memory while it reaches back to after, else from the
// segments on disk. first is the lowest number that cannot have left with
// a deleted segment: a caller whose cursor lies below first-1 may have
// missed requests for good. next is the cursor for the following call.
// Numbers have holes (a start jumps ahead, a record can be sampled out,
// dropped or erased); a request of an erased address is never returned.
func (r *RequestRing) Served(after uint64, limit, maxBytes int) (rows []reqring.RequestEntry, first, next uint64) {
	t := r.servedLog.Load()
	if t == nil {
		return nil, 0, after
	}
	first = r.servedFiles.floor.Load() + 1
	t.mu.Lock()
	memFirst, end := t.next-uint64(t.n), t.next
	t.mu.Unlock()
	if after >= end {
		// A cursor of another run of numbers (the caller compares epochs),
		// or nothing new.
		return nil, first, end - 1
	}
	if after+1 < memFirst {
		if rows = r.servedDisk(after, memFirst, limit, maxBytes); len(rows) > 0 {
			return rows, first, rows[len(rows)-1].Seq
		}
		// Nothing on disk in between (a jump, or all of it erased or lost):
		// go on with what memory holds.
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	memFirst = t.next - uint64(t.n)
	from := max(after+1, memFirst)
	size := 0
	next = from - 1
	for seq := from; seq < t.next && len(rows) < limit && size < maxBytes; seq++ {
		e := &t.buf[(t.head+int(seq-memFirst))%len(t.buf)]
		next = seq
		if !e.Client.IsValid() {
			continue // erased
		}
		rows = append(rows, *e)
		size += entryBytes(e) + 64
	}
	return rows, first, next
}

// servedDisk reads the requests with a number above after and below the
// bound from the segments, in the order of their numbers. Pinned segments
// are read too: they hold what sampling left out of the others; a request
// in both counts once.
func (r *RequestRing) servedDisk(after, below uint64, limit, maxBytes int) []reqring.RequestEntry {
	s := &r.servedFiles
	s.scan.Lock()
	defer s.scan.Unlock()
	r.Flush()
	r.filesLock.Lock()
	files := append([]*segmentFile(nil), r.files...)
	r.filesLock.Unlock()
	var cand []reqring.RequestEntry
	ceil := below // exclusive
	compact := func() {
		sort.Slice(cand, func(i, j int) bool { return cand[i].Seq < cand[j].Seq })
		out := cand[:0]
		for i := range cand {
			if i > 0 && cand[i].Seq == cand[i-1].Seq {
				continue
			}
			out = append(out, cand[i])
		}
		cand = out
		if len(cand) > limit {
			clear(cand[limit:])
			cand = cand[:limit]
			ceil = cand[limit-1].Seq + 1
		}
	}
	// Numbers rise with time, so the files are read oldest first. They are
	// not strictly ordered between neighbours (requests finish side by
	// side, a pinned segment repeats the minutes before it): after enough
	// rows were found, the files of the next two steps are still read.
	reached := int64(-1)
	margin := 2 * cr.SegmentStep.Milliseconds()
	for _, f := range files {
		r.filesLock.Lock()
		info := *f
		r.filesLock.Unlock()
		if info.gone {
			continue
		}
		if reached >= 0 && info.start > reached+margin {
			break
		}
		if !info.seqKnown {
			info.seqMin, info.seqMax = r.scanServedNumbers(f)
		}
		if info.seqMax <= after || info.seqMin >= ceil {
			continue
		}
		_ = r.load(&info, func(_ int, x *ringRecord) bool {
			if x.Seq > after && x.Seq < ceil && x.IP.IsValid() {
				cand = append(cand, x.entry())
				if len(cand) >= 4*limit+64 {
					compact()
				}
			}
			return true
		})
		if reached < 0 && len(cand) >= limit {
			reached = info.start
		}
	}
	compact()
	size := 0
	for i := range cand {
		if size >= maxBytes {
			return cand[:i]
		}
		size += entryBytes(&cand[i]) + 64
	}
	return cand
}

// scanServedNumbers reads a file once for the range of its numbers and keeps it.
func (r *RequestRing) scanServedNumbers(f *segmentFile) (mn, mx uint64) {
	r.filesLock.Lock()
	info := *f
	r.filesLock.Unlock()
	if info.open {
		return info.seqMin, info.seqMax
	}
	if err := r.load(&info, func(_ int, x *ringRecord) bool {
		if x.Seq != 0 {
			if mn == 0 || x.Seq < mn {
				mn = x.Seq
			}
			mx = max(mx, x.Seq)
		}
		return true
	}); err != nil {
		return 0, 0 // unreadable now: asked again with the next answer
	}
	r.filesLock.Lock()
	if !f.seqKnown {
		f.seqMin, f.seqMax, f.seqKnown = mn, mx, true
	}
	r.filesLock.Unlock()
	r.servedFiles.dirty.Store(true)
	return mn, mx
}

// entry turns a record of this node back into the entry another node
// takes (AddForeign). The record holds the redacted path, not the template
// it was made from, and no pin: the node that takes it writes it as it
// would write its own.
func (r *ringRecord) entry() reqring.RequestEntry {
	e := reqring.RequestEntry{T: r.T, Client: r.IP, Site: r.Site, Host: r.Host, Template: r.Path, Referrer: r.Ref, UA: r.UA, Rules: r.Rules, NRules: r.NRules,
		Score: r.Score, Status: r.Status, BytesOut: r.BytesOut, ASN: r.ASN, Country: r.Country, Method: r.Method, Outcome: r.Outcome, WBReason: r.WBReason,
		NetClass: r.NetClass, UAClass: r.UAClass, Browser: r.Browser, OS: r.OS, Device: r.Device, BotCat: r.BotCat, Verif: r.Verif, Bot: r.Bot,
		Dur: r.Dur, PageView: r.PageView, Crawler: r.Crawler, Seq: r.Seq}
	if e.Site == "_any" {
		e.Site = ""
	}
	if r.PathRaw {
		e.RawPath = r.Path
	}
	if r.HasEvent {
		e.EventID = reqring.FormatUUIDBytes(r.EventID)
	}
	return e
}
