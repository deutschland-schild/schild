package request_ring

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// SetBots sets the bot names used for the wire form (nil: bot ids "bot-<n>").
func (r *RequestRing) SetBots(b reqring.BotNames) {
	r.filesLock.Lock()
	r.botNames = b
	r.filesLock.Unlock()
}

func (r *RequestRing) currentBotNames() reqring.BotNames {
	r.filesLock.Lock()
	defer r.filesLock.Unlock()
	return r.botNames
}

// lockForQuery takes the query lock, waiting for a running query: the list, the
// aggregates of the dashboard panels and the background scan of the
// false-positive hints queue up instead of failing; ErrBusy after maxQueryWait.
func (r *RequestRing) lockForQuery(ctx context.Context) error {
	t := time.NewTimer(maxQueryWait)
	defer t.Stop()
	select {
	case r.queryLock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return reqring.ErrBusy
	}
}

func (r *RequestRing) unlockAfterQuery() { <-r.queryLock }

// maxQueryWait for the query lock.
const maxQueryWait = 20 * time.Second

// Window reports the time the ring may answer: [now - keep_hours, now].
func (r *RequestRing) Window(now time.Time) (time.Time, time.Time) {
	return now.Add(-time.Duration(r.cfg.KeepHours) * time.Hour), now
}

// Covers reports whether [from, to) lies within keep_hours of now.
func (r *RequestRing) Covers(from, to, now time.Time) bool {
	lo, _ := r.Window(now)
	return !from.Before(lo.Add(-time.Minute)) && from.Before(to)
}

// Oldest is the time of the oldest record kept (zero when empty).
func (r *RequestRing) Oldest() time.Time {
	r.filesLock.Lock()
	defer r.filesLock.Unlock()
	var o int64
	for _, f := range r.files {
		if f.kind == kindSampled && f.count > 0 && (o == 0 || f.min < o) {
			o = f.min
		}
	}
	if o == 0 {
		return time.Time{}
	}
	return time.UnixMilli(o)
}

// coveredFrom is the start of the oldest segment kept (ms; 0 none): from
// then on a missing record was sampled out or dropped, not expired.
func (r *RequestRing) coveredFrom() int64 {
	r.filesLock.Lock()
	defer r.filesLock.Unlock()
	var o int64
	for _, f := range r.files {
		if f.kind == kindSampled && (o == 0 || min(f.start, f.min) < o) {
			o = min(f.start, f.min)
		}
	}
	return o
}

// snapshot copies the infos of files of a kind overlapping [from, to] ms.
func (r *RequestRing) snapshot(kind byte, from, to int64) []segmentFile {
	r.filesLock.Lock()
	defer r.filesLock.Unlock()
	var out []segmentFile
	for _, f := range r.files {
		if f.kind != kind || f.gone {
			continue
		}
		mx := f.max
		if f.open {
			mx = 1<<62 - 1
		}
		mn := f.min
		if f.count == 0 {
			mn = f.start
		}
		// Records can be older than their segment's start (long requests
		// finish late), never newer than its max.
		if mx < from || mn > to {
			continue
		}
		out = append(out, *f)
	}
	return out
}

// load decodes the records of a file and calls fn with each in file order;
// fn returns false to stop. A file deleted meanwhile counts as empty.
func (r *RequestRing) load(fi *segmentFile, fn func(idx int, rec *ringRecord) bool) error {
	return r.loadAnchors(fi, fn, nil)
}

func (r *RequestRing) loadAnchors(fi *segmentFile, fn func(idx int, rec *ringRecord) bool, anchor func(ev [16]byte, visitor [8]byte, t int64)) error {
	frames, start, err := fi.readFrames()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var d segmentTexts
	var rec ringRecord
	_, err = walkFrames(frames, start, &d, frameVisitor{
		rec: func(idx int, p []byte) bool {
			if decodeRecord(p, start, &d, &rec) != nil {
				return true
			}
			if !fn(idx, &rec) {
				return false
			}
			return true
		},
		anchor: anchorVisitor(&d, anchor),
	})
	return err
}

// readFrames reads the frames of f; a compressed file whose .raw file is
// missing is read as its .z sibling ("compressed meanwhile").
func (f *segmentFile) readFrames() ([]byte, int64, error) {
	frames, _, _, start, err := readFrames(f.path)
	if err != nil && f.raw && errors.Is(err, os.ErrNotExist) {
		// compressed meanwhile
		frames, _, _, start, err = readFrames(strings.TrimSuffix(f.path, ".raw") + ".z")
	}
	return frames, start, err
}

// anchorVisitor builds the frame visitor that reports the visitor key of an
// anchor frame from the dictionary; nil without an anchor callback.
func anchorVisitor(d *segmentTexts, anchor func(ev [16]byte, visitor [8]byte, t int64)) func(ev [16]byte, vid uint64, t int64) {
	return func(ev [16]byte, vid uint64, t int64) {
		if anchor == nil {
			return
		}
		if v, ok := d.get(dictVisitor, vid); ok && len(v) == 8 {
			var vk [8]byte
			copy(vk[:], v)
			anchor(ev, vk, t)
		}
	}
}

// rawMatchesTemplate reports whether a real (redacted) path has the path
// template tpl (FEAT-11: the top lists show templates, the records real paths).
// The segment count is compared first, so most records skip the templating.
func rawMatchesTemplate(path, tpl string) bool {
	return strings.Count(path, "/") == strings.Count(tpl, "/") && pathtpl.Template(path) == tpl
}

func (r *ringRecord) matches(f *reqring.Filter) bool {
	return r.matchesDimensions(f) && r.matchesTaxonomy(f) && r.matchesVisitor(f)
}

// matchesDimensions compares the site, path and rule dimensions.
func (r *ringRecord) matchesDimensions(f *reqring.Filter) bool {
	if f.Site != "" && r.Site != f.Site {
		return false
	}
	if f.Path != "" && r.Path != f.Path && !(r.PathRaw && rawMatchesTemplate(r.Path, f.Path)) {
		return false
	}
	if f.Rule != "" {
		ok := false
		for i := uint8(0); i < r.NRules; i++ {
			ok = ok || r.Rules[i] == f.Rule
		}
		if !ok {
			return false
		}
	}
	return true
}

// matchesTaxonomy compares the outcome, status class and country dimensions.
func (r *ringRecord) matchesTaxonomy(f *reqring.Filter) bool {
	if f.Outcome >= 0 && int(r.Outcome) != f.Outcome {
		return false
	}
	if f.StatusClass > 0 && int(r.Status/100) != f.StatusClass {
		return false
	}
	if f.Country != "" && r.countryCode() != f.Country {
		return false
	}
	return true
}

// matchesVisitor compares the bot and visitor dimensions.
func (r *ringRecord) matchesVisitor(f *reqring.Filter) bool {
	if f.BotCategory >= 0 && int(r.BotCat) != f.BotCategory {
		return false
	}
	if f.Bot >= 0 && (!r.HasBot || int(r.Bot) != f.Bot) {
		return false
	}
	if f.Verif >= 0 && int(r.Verif) != f.Verif {
		return false
	}
	if f.Visitor != nil && r.Visitor != *f.Visitor {
		return false
	}
	if f.IP.IsValid() && r.IP != f.IP {
		return false
	}
	if f.UserAgent != "" && !strings.Contains(strings.ToLower(r.UA), f.UserAgent) {
		return false
	}
	return true
}

func (r *ringRecord) countryCode() string {
	if r.Country[0] < 'A' || r.Country[0] > 'Z' || r.Country[1] < 'A' || r.Country[1] > 'Z' {
		return "ZZ"
	}
	return string(r.Country[:])
}

func (r *ringRecord) wire(bn reqring.BotNames) cr.Record {
	out := cr.Record{T: reqring.FormatMs(r.T), Site: r.Site, Host: r.Host, Path: r.Path, PathKind: "template", Method: reqring.Methods[r.Method],
		Status: int(r.Status), Outcome: cr.Outcomes[r.Outcome], AnomalyScore: int(r.Score), Country: r.countryCode(), ASN: r.ASN,
		NetClass: netclass.Classes[r.NetClass&15], Browser: pick(cm.BrowserFamilies, r.Browser), OS: pick(cm.OSFamilies, r.OS),
		Device: pick(cm.DeviceClasses, r.Device), BotCategory: pick(cm.BotCategories, r.BotCat), Referrer: r.Ref,
		DurationMS: reqring.LatencyMS(r.Dur), BytesOut: r.BytesOut, PageView: r.PageView, Visitor: cr.VisitorPrefix + hex.EncodeToString(r.Visitor[:])}
	if r.IP.IsValid() {
		out.IP = r.IP.String()
	}
	out.UserAgent = r.UA
	if r.PathRaw {
		out.PathKind = "redacted"
	}
	if out.Host == "" {
		out.Host = "_"
	}
	if out.Referrer == "" {
		out.Referrer = cm.ReferrerDirect
	}
	if out.Status < 100 || out.Status > 599 {
		out.Status = 502
	}
	for i := uint8(0); i < r.NRules; i++ {
		out.Rules = append(out.Rules, r.Rules[i])
	}
	if r.HasEvent {
		out.EventID = reqring.FormatUUIDBytes(r.EventID)
	}
	if r.HasBot {
		out.Bot = botName(bn, r.Bot)
		if r.Verif >= 1 && int(r.Verif) <= len(bots.Verifications) {
			out.Verification = bots.Verifications[r.Verif-1]
		}
	}
	return out
}

func botName(bn reqring.BotNames, id uint16) string {
	if bn != nil {
		if s := bn.BotName(id); s != "" {
			return s
		}
	}
	return "bot-" + strconv.Itoa(int(id))
}

func pick(list []string, i uint8) string {
	if int(i) < len(list) {
		return list[i]
	}
	return list[len(list)-1]
}

type pageCursor struct {
	start int64
	idx   int
}

func parsePageCursor(s string) (pageCursor, bool) {
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return pageCursor{}, false
	}
	st, err1 := strconv.ParseInt(a, 36, 64)
	i, err2 := strconv.ParseInt(b, 36, strconv.IntSize) // the index is an int
	if err1 != nil || err2 != nil || st <= 0 || i < 0 {
		return pageCursor{}, false
	}
	return pageCursor{st, int(i)}, true
}

func (c pageCursor) String() string {
	return strconv.FormatInt(c.start, 36) + "." + strconv.FormatInt(int64(c.idx), 36)
}

// recordPage is the state of one queryRequests page scan: the ring, the page
// being filled, the files of the range newest first, the scanned record
// count and the bot names of the wire form.
type recordPage struct {
	r       *RequestRing
	page    *cr.Page
	files   []segmentFile
	p       reqring.QueryParams
	bn      reqring.BotNames
	scanned int
}

// Query answers queryRequests: matching records newest first (by segment,
// then by order within it), at most MaxScan records read per call, then
// scan_capped with a cursor.
func (r *RequestRing) Query(ctx context.Context, p reqring.QueryParams, now time.Time) (cr.Page, error) {
	p, cur, err := r.queryParams(p, now)
	if err != nil {
		return cr.Page{}, err
	}
	if err := r.lockForQuery(ctx); err != nil {
		return cr.Page{}, err
	}
	defer r.unlockAfterQuery()
	r.Flush()
	q := r.newQueryPage(p)
	if err := q.scan(ctx, cur); err != nil {
		return cr.Page{}, err
	}
	return *q.page, nil
}

// queryParams applies the defaults and validates the parameters of a query.
func (r *RequestRing) queryParams(p reqring.QueryParams, now time.Time) (reqring.QueryParams, pageCursor, error) {
	if p.MaxWindow <= 0 {
		p.MaxWindow = cr.MaxQueryWindow
	}
	if p.MaxScan <= 0 {
		p.MaxScan = cr.MaxScan
	}
	if p.Limit <= 0 {
		p.Limit = 50
	}
	if !p.From.Before(p.To) {
		return p, pageCursor{}, &reqring.ErrInvalid{Param: "from", Msg: "from muss vor to liegen"}
	}
	if p.To.Sub(p.From) > p.MaxWindow {
		return p, pageCursor{}, &reqring.ErrInvalid{Param: "from", Msg: fmt.Sprintf("höchstens %s auf einmal", hoursText(p.MaxWindow))}
	}
	if lo, _ := r.Window(now); p.From.Before(lo.Add(-time.Minute)) {
		return p, pageCursor{}, &reqring.ErrInvalid{Param: "from", Msg: "nur die letzten " + hoursText(time.Duration(r.cfg.KeepHours)*time.Hour)}
	}
	var cur pageCursor
	if p.Cursor != "" {
		c, ok := parsePageCursor(p.Cursor)
		if !ok {
			return p, pageCursor{}, &reqring.ErrInvalid{Param: "cursor", Msg: "unbekannter Cursor"}
		}
		cur = c
	}
	return p, cur, nil
}

// newQueryPage prepares the page of one query: the files of the range,
// newest first, and the page header with the covered-from mark.
func (r *RequestRing) newQueryPage(p reqring.QueryParams) *recordPage {
	from, to := p.From.UnixMilli(), p.To.UnixMilli()
	files := r.snapshot(kindSampled, from, to)
	sort.Slice(files, func(i, j int) bool { return files[i].start > files[j].start })
	page := cr.Page{From: reqring.FormatMs(from), To: reqring.FormatMs(to), Items: []cr.Record{}, SampleRate: 1, KeepHours: r.cfg.KeepHours}
	if c := r.coveredFrom(); c > 0 {
		k := reqring.FormatMs(c)
		page.KeptFrom = &k
	}
	return &recordPage{r: r, page: &page, files: files, p: p, bn: r.currentBotNames()}
}

// scan walks the files newest first and fills the page: matching records
// up to the limit, or the scan cap and the continuation cursor. A
// cancelled context ends the scan with its error.
func (q *recordPage) scan(ctx context.Context, cur pageCursor) error {
	from, to := q.p.From.UnixMilli(), q.p.To.UnixMilli()
	for fi := range q.files {
		f := &q.files[fi]
		if cur.start != 0 && f.start > cur.start {
			continue
		}
		if err := ctx.Err(); err != nil {
			q.page.Scanned = q.scanned
			return err
		}
		q.page.SampleRate = min(q.page.SampleRate, f.rate())
		// Decode the file, keep its records up to the cursor.
		recs, ok := q.fileRecords(f, cur)
		if !ok {
			continue
		}
		lo := max(0, len(recs)-(q.p.MaxScan-q.scanned))
		if q.scanRecords(fi, f, recs, lo, from, to) {
			return nil
		}
		cur = pageCursor{}
	}
	q.page.Scanned = q.scanned
	return nil
}

// fileRecords decodes the records of f up to the cursor; ok is false when
// the file cannot be read (skipped, like an empty file).
func (q *recordPage) fileRecords(f *segmentFile, cur pageCursor) ([]ringRecord, bool) {
	var recs []ringRecord
	hi := -1
	if cur.start == f.start {
		hi = cur.idx
	}
	err := q.r.load(f, func(idx int, x *ringRecord) bool {
		if hi >= 0 && idx >= hi {
			return false
		}
		recs = append(recs, *x)
		return true
	})
	if err != nil {
		return nil, false
	}
	return recs, true
}

// scanRecords matches the records of f (index lo..len-1, newest first) and
// appends them to the page; true means the page is full or scan-capped and
// the scan is done.
func (q *recordPage) scanRecords(fi int, f *segmentFile, recs []ringRecord, lo int, from, to int64) bool {
	for i := len(recs) - 1; i >= lo; i-- {
		x := &recs[i]
		q.scanned++
		if x.T < from || x.T >= to || !x.matches(&q.p.Filter) {
			continue
		}
		q.page.Items = append(q.page.Items, x.wire(q.bn))
		if len(q.page.Items) == q.p.Limit {
			if i > 0 || fi < len(q.files)-1 {
				c := pageCursor{f.start, i}.String()
				if i == 0 {
					c = pageCursor{nextStart(q.files, fi), 1 << 30}.String()
				}
				q.page.NextCursor = &c
			}
			q.page.Scanned = q.scanned
			return true
		}
	}
	if lo > 0 {
		q.capCursor(f.start, lo)
		return true
	}
	if q.scanned >= q.p.MaxScan && fi < len(q.files)-1 {
		q.capCursor(nextStart(q.files, fi), 1<<30)
		return true
	}
	return false
}

// capCursor sets the scan-capped continuation cursor at start/idx.
func (q *recordPage) capCursor(start int64, idx int) {
	c := pageCursor{start, idx}.String()
	q.page.NextCursor, q.page.ScanCapped = &c, true
	q.page.Scanned = q.scanned
}

func nextStart(files []segmentFile, i int) int64 {
	if i+1 < len(files) {
		return files[i+1].start
	}
	return 1
}

func hoursText(d time.Duration) string {
	h := int(d / time.Hour)
	if h > 48 && h%24 == 0 {
		return strconv.Itoa(h/24) + " Tage"
	}
	if h == 1 {
		return "1 Stunde"
	}
	return strconv.Itoa(h) + " Stunden"
}
