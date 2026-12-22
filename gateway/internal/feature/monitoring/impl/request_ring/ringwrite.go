package request_ring

import (
	"encoding/binary"
	"os"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// keep reports whether a visitor is in the sample of a level.
func keep(v [8]byte, level uint8) bool {
	if level == 0 {
		return true
	}
	return binary.BigEndian.Uint64(v[:])>>(64-level) == 0
}

func (r *Ring) handle(e *reqring.Entry) {
	now := r.cfg.Now()
	rec := &r.scratch
	r.toRec(e, rec, now)
	r.mem.add(rec)
	r.pinWrite(e, rec, now)
	seg := r.segFor(rec.T, now)
	if seg == nil {
		return
	}
	if !keep(rec.Visitor, seg.info.level) {
		r.sampled.Add(1)
		return
	}
	if err := seg.write(rec); err != nil {
		r.logs.Warn(r.cfg.Log, "request ring: write failed", "err", err)
		return
	}
	r.written.Add(1)
	r.noteRec(seg, rec.T, rec.Seq)
}

func (r *Ring) noteRec(s *segWriter, t int64, seq uint64) {
	r.mu.Lock()
	fi := s.info
	if seq != 0 {
		if fi.seqMin == 0 || seq < fi.seqMin {
			fi.seqMin = seq
		}
		fi.seqMax = max(fi.seqMax, seq)
	}
	if fi.count == 0 || t < fi.min {
		fi.min = t
	}
	if t > fi.max {
		fi.max = t
	}
	fi.count++
	d := s.size - fi.size
	fi.size = s.size
	r.bytes += d
	r.mu.Unlock()
}

// toRec builds the record of an entry: visitor key instead of the address,
// normalised host, template or redacted path, robots.txt check.
func (r *Ring) toRec(e *reqring.Entry, rec *Rec, now time.Time) {
	*rec = Rec{T: e.T, Site: e.Site, Host: normHost(e.Host), Ref: e.Referrer, Rules: e.Rules, NRules: min(e.NRules, 3),
		PageView: e.PageView, Method: e.Method, Status: e.Status, Outcome: e.Outcome, WBReason: e.WBReason, Score: e.Score,
		Country: e.Country, ASN: e.ASN, NetClass: e.NetClass, UAClass: e.UAClass, Browser: e.Browser, OS: e.OS, Device: e.Device, BotCat: e.BotCat,
		Bot: e.Bot, Verif: e.Verif, HasBot: e.Bot != 0, Dur: e.Dur, BytesOut: e.BytesOut, Crawler: e.Crawler, Seq: e.Seq}
	if rec.Site == "" {
		rec.Site = "_any"
	}
	rec.Path = e.Template
	if r.cfg.RawPath != nil && e.RawPath != "" && r.cfg.RawPath(rec.Host) {
		rec.Path, rec.PathRaw = cutPath(redact.Path(e.RawPath)), true
	}
	rec.Path = cutPath(rec.Path)
	if rec.Path == "" {
		rec.Path = "/"
	}
	if id, ok := parseUUID(e.EventID); ok {
		rec.EventID, rec.HasEvent = id, true
	}
	if rec.HasBot && r.cfg.Robots != nil && e.RawPath != "" {
		rec.Disallowed = r.cfg.Robots(rec.Site, e.Bot, e.RawPath)
	}
	rec.NetClass = clampToLen(rec.NetClass, len(reqring.NetClasses))
	rec.Method = clampToLen(rec.Method, len(reqring.Methods))
	rec.UAClass = clampToLen(rec.UAClass, len(cm.UAClasses))
	rec.BotCat = clampBotCat(rec.BotCat)
	rec.Visitor = r.visitorKey(e.Client, now)
	rec.IP = e.Client.Unmap().WithZone("")
	rec.UA = r.userAgent(e.UA)
}

// clampToLen bounds an enum index to the class table it names.
func clampToLen(v uint8, n int) uint8 {
	if int(v) >= n {
		return uint8(n - 1)
	}
	return v
}

// clampBotCat bounds the bot category to the known categories, leaving the
// last one (unknown) free.
func clampBotCat(v uint8) uint8 {
	if int(v) >= len(cm.BotCategories) {
		return uint8(len(cm.BotCategories) - 2)
	}
	return v
}

// userAgent cleans a User-Agent (length, control characters) once: there are few distinct ones, and this
// runs for every request (writer goroutine). The cache starts over when full.
func (r *Ring) userAgent(ua string) string {
	if ua == "" {
		return ""
	}
	if v, ok := r.uas[ua]; ok {
		return v
	}
	v := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, redact.UserAgent(ua))
	if len(r.uas) >= maxUAs {
		clear(r.uas)
	}
	r.uas[strings.Clone(ua)] = v
	return v
}

// maxUAs bounds the User-Agent cache of the writer (about 8 MiB at worst).
const maxUAs = 8192

// cutPath bounds a path at 512 bytes on a UTF-8 boundary and drops control
// characters (RequestRecord.path).
func cutPath(p string) string {
	if len(p) > 512 {
		p = p[:512]
		for len(p) > 0 && p[len(p)-1]&0xC0 == 0x80 {
			p = p[:len(p)-1]
		}
		if len(p) > 0 && p[len(p)-1] >= 0xC0 {
			p = p[:len(p)-1]
		}
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return strings.Map(func(c rune) rune {
				if c < 0x20 || c == 0x7f {
					return -1
				}
				return c
			}, p)
		}
	}
	return p
}

// normHost lower-cases a Host header and drops the port and a trailing
// dot; control characters make it empty.
func normHost(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			h = h[:i+1]
		}
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 253 {
		h = h[:253]
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c < 0x20 || c == 0x7f || c >= 0x80 {
			return ""
		}
		if c >= 'A' && c <= 'Z' {
			return strings.ToLower(h)
		}
	}
	return h
}

// segFor returns the open segment for a record, rotating at the 10 min
// boundary of the writer's clock and when a segment outgrows its share of
// the cap or its dictionaries.
func (r *Ring) segFor(t int64, now time.Time) *segWriter {
	nowMs := now.UnixMilli()
	slot := nowMs - nowMs%cr.SegmentStep.Milliseconds()
	if r.seg != nil && (r.seg.info.start < slot || r.seg.full()) {
		r.rotate(false)
	}
	if r.seg != nil && r.seg.size > r.segRawLimit() {
		r.rotate(true)
	}
	if r.seg == nil {
		if r.seg = r.openSeg(kindSeg, slot, r.level); r.seg == nil {
			return nil
		}
	}
	return r.seg
}

// openSeg creates a segment for the 10 min slot, or the next millisecond when
// the slot was already cut early; the new segment and its start are indexed.
// The watermark advances before the attempt, so a failure moves the next
// try on by one millisecond instead of retrying the same path. A nil result
// means the segment could not be opened.
func (r *Ring) openSeg(kind byte, slot int64, level uint8) *segWriter {
	start := slot
	last := &r.lastSegStart
	if kind == kindPin {
		last = &r.lastPinStart
	}
	if start <= *last {
		start = *last + 1 // a segment cut early: the next one of the same 10 min
	}
	*last = start
	s, err := createSeg(r.dir, kind, level, start)
	if err != nil {
		msg := "request ring: cannot open a segment"
		if kind == kindPin {
			msg = "request ring: cannot open a pinned segment"
		}
		r.logs.Warn(r.cfg.Log, msg, "err", err)
		return nil
	}
	r.addFile(s.info)
	return s
}

func (r *Ring) addFile(fi *fileInfo) {
	r.mu.Lock()
	r.files = append(r.files, fi)
	r.bytes += fi.size
	r.sortFiles()
	r.mu.Unlock()
}

// slotBudget is the share of the cap of one 10 min segment: 48 h of
// segments fill the cap (FEAT-11). A longer keep_hours does not make it
// smaller: quiet days stay complete and the oldest go first above the cap;
// only a wave samples, so it cannot push out the history at once.
func (r *Ring) slotBudget() int64 {
	return r.cfg.MaxBytes / int64(min(r.cfg.KeepHours, cr.SampleBudgetHours)*6)
}

// segRawLimit: a raw segment larger than this is cut early and the next
// one samples harder (the compressed form is about rawRatio smaller).
func (r *Ring) segRawLimit() int64 {
	r.mu.Lock()
	ratio := r.rawRatio // written by the closer
	r.mu.Unlock()
	l := int64(float64(r.slotBudget()) * max(ratio, 1) * 1.5)
	return max(l, 64<<10)
}

// rotate closes the open segment. cut: it outgrew its budget, the next one
// keeps half the visitors.
func (r *Ring) rotate(cut bool) {
	s := r.seg
	r.seg = nil
	r.closeSeg(s)
	if cut && r.level < maxLevel {
		r.level++
	}
}

func (r *Ring) closeSeg(s *segWriter) {
	if err := s.close(); err != nil {
		r.logs.Warn(r.cfg.Log, "request ring: closing a segment failed", "err", err)
	}
	r.mu.Lock()
	s.info.open = false
	d := s.size - s.info.size
	s.info.size = s.size
	r.bytes += d
	r.mu.Unlock()
	r.served.dirty.Store(true) // its range of numbers goes into the index
	select {
	case r.closing <- s.info:
	default:
		r.closeFile(s.info) // the closer is behind: close here
	}
}

// closeFile compresses a closed raw segment (closer goroutine).
func (r *Ring) closeFile(fi *fileInfo) {
	r.mu.Lock()
	gone, path, rawSize := fi.gone, fi.path, fi.size
	r.mu.Unlock()
	if gone {
		return
	}
	nfi, err := compressFile(path)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.logs.Warn(r.cfg.Log, "request ring: compressing a segment failed, removed", "err", err)
		os.Remove(path)
		r.dropFileLocked(fi)
		return
	}
	if fi.gone { // deleted by the cap while compressing
		os.Remove(nfi.path)
		return
	}
	r.bytes += nfi.size - fi.size
	fi.path, fi.size, fi.raw, fi.min, fi.max, fi.count = nfi.path, nfi.size, false, nfi.min, nfi.max, nfi.count
	if fi.kind == kindSeg && nfi.size > 0 {
		r.lastZ, r.lastLevel = nfi.size, fi.level
		r.rawRatio = float64(rawSize) / float64(nfi.size)
	}
}

func (r *Ring) dropFileLocked(fi *fileInfo) {
	for i, f := range r.files {
		if f == fi {
			r.files = append(r.files[:i], r.files[i+1:]...)
			r.bytes -= fi.size
			fi.gone = true
			return
		}
	}
}

func (r *Ring) flushOpen() {
	for _, s := range []*segWriter{r.seg, r.pin} {
		if s != nil {
			if err := s.flush(); err != nil {
				r.logs.Warn(r.cfg.Log, "request ring: flush failed", "err", err)
			}
		}
	}
}

// housekeep runs every second: flush, rotation of an idle segment, the
// sampling level, retention, the cap, expired pins and the memory ring.
func (r *Ring) housekeep(now time.Time) {
	r.flushOpen()
	nowMs := now.UnixMilli()
	slot := nowMs - nowMs%cr.SegmentStep.Milliseconds()
	if r.seg != nil && r.seg.info.start < slot {
		r.rotate(false)
		r.adjustLevel()
	}
	if r.pin != nil && r.pin.info.start < slot {
		r.closeSeg(r.pin)
		r.pin = nil
	}
	for v, p := range r.pins {
		if p.until < nowMs {
			delete(r.pins, v)
		}
	}
	r.mem.expire(nowMs - cr.ContextRingWindow.Milliseconds())
	r.retain(now)
	r.saveServed()
	r.logs.Flush()
}

// adjustLevel picks the sampling level of the next segment from the size
// of the last closed one: a segment may use its share of the cap
// (max_size_mb / (min(keep_hours, 48) x 6)); above it the next keeps half the
// visitors per step, below 40 % of it twice as many.
func (r *Ring) adjustLevel() {
	r.mu.Lock()
	z, lv := r.lastZ, r.lastLevel
	r.mu.Unlock()
	b := r.slotBudget()
	if z <= 0 || b <= 0 {
		return
	}
	full := float64(z) * float64(uint64(1)<<lv) // estimated size unsampled
	l := uint8(0)
	for l < maxLevel && full/float64(uint64(1)<<l) > float64(b)*0.8 {
		l++
	}
	switch {
	case l > r.level:
		r.level = l
	case l < r.level && float64(z) < float64(b)*0.4:
		r.level--
	}
}

// retain deletes segments older than keep_hours, pinned context segments
// older than PinKeepHours (FEAT-12, FEAT-11) and, above max_size_mb, the oldest files
// first, pinned or not (ADR-0011). An open segment that alone exceeds the cap is
// cut.
func (r *Ring) retain(now time.Time) {
	cutoff := now.Add(-time.Duration(r.cfg.KeepHours) * time.Hour).UnixMilli()
	pinCutoff := now.Add(-time.Duration(r.cfg.PinKeepHours) * time.Hour).UnixMilli()
	r.mu.Lock()
	del, over := r.retainLocked(cutoff, pinCutoff)
	r.mu.Unlock()
	removeSegments(del)
	if over && r.seg != nil {
		r.rotate(true)
	}
}

// retainLocked applies the age cutoffs and the cap under r.mu and reports
// the files to remove and whether the cap is still exceeded.
func (r *Ring) retainLocked(cutoff, pinCutoff int64) ([]string, bool) {
	var del []string
	keepF := r.files[:0]
	for _, f := range r.files {
		cut := cutoff
		if f.kind == kindPin {
			cut = pinCutoff
		}
		if !f.open && f.max < cut && f.start < cut {
			del = append(del, f.path)
			r.bytes -= f.size
			f.gone = true
			r.served.left(f)
			continue
		}
		keepF = append(keepF, f)
	}
	r.files = keepF
	for r.bytes > r.cfg.MaxBytes {
		i := 0
		for i < len(r.files) && r.files[i].open {
			i++
		}
		if i == len(r.files) {
			break
		}
		f := r.files[i]
		del = append(del, f.path)
		r.bytes -= f.size
		f.gone = true
		r.served.left(f)
		r.files = append(r.files[:i], r.files[i+1:]...)
	}
	return del, r.bytes > r.cfg.MaxBytes
}

// removeSegments removes the files retention dropped, and the compressed
// form of a raw segment that was compressed meanwhile.
func removeSegments(paths []string) {
	for _, p := range paths {
		os.Remove(p)
		if strings.HasSuffix(p, ".raw") {
			os.Remove(strings.TrimSuffix(p, ".raw") + ".z") // compressed meanwhile
		}
	}
}
