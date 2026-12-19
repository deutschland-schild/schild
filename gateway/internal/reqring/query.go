package reqring

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/platform/pathtpl"
)

// ErrBusy: another query held the lock longer than maxWait (one at a time
// per gateway; 429).
var ErrBusy = errors.New("reqring: another request query is running")

// ErrInvalid is a bad parameter (400 invalid with the parameter's pointer).
type ErrInvalid struct{ Param, Msg string }

func (e *ErrInvalid) Error() string { return e.Param + ": " + e.Msg }

// BotNames maps catalogue bot ids to their compact numbers and back.
type BotNames interface {
	BotID(name string) (uint16, bool)
	BotName(id uint16) string
}

// SetBots sets the bot names used for the wire form (nil: bot ids "bot-<n>").
func (r *Ring) SetBots(b BotNames) { r.mu.Lock(); r.botNames = b; r.mu.Unlock() }

func (r *Ring) bots() BotNames {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.botNames
}

// wait takes the query lock, waiting for a running query: the list, the
// aggregates of the dashboard panels and the background scan of the
// false-positive hints queue up instead of failing; ErrBusy after maxWait.
func (r *Ring) wait(ctx context.Context) error {
	t := time.NewTimer(maxWait)
	defer t.Stop()
	select {
	case r.qsem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return ErrBusy
	}
}

func (r *Ring) unlock() { <-r.qsem }

// maxWait for the query lock.
const maxWait = 20 * time.Second

// Window reports the time the ring may answer: [now - keep_hours, now].
func (r *Ring) Window(now time.Time) (time.Time, time.Time) {
	return now.Add(-time.Duration(r.cfg.KeepHours) * time.Hour), now
}

// Covers reports whether [from, to) lies within keep_hours of now.
func (r *Ring) Covers(from, to, now time.Time) bool {
	lo, _ := r.Window(now)
	return !from.Before(lo.Add(-time.Minute)) && from.Before(to)
}

// Oldest is the time of the oldest record kept (zero when empty).
func (r *Ring) Oldest() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	var o int64
	for _, f := range r.files {
		if f.kind == kindSeg && f.count > 0 && (o == 0 || f.min < o) {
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
func (r *Ring) coveredFrom() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var o int64
	for _, f := range r.files {
		if f.kind == kindSeg && (o == 0 || min(f.start, f.min) < o) {
			o = min(f.start, f.min)
		}
	}
	return o
}

// snapshot copies the infos of files of a kind overlapping [from, to] ms.
func (r *Ring) snapshot(kind byte, from, to int64) []fileInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []fileInfo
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
func (r *Ring) load(fi *fileInfo, fn func(idx int, rec *Rec) bool) error {
	return r.loadAnchors(fi, fn, nil)
}

func (r *Ring) loadAnchors(fi *fileInfo, fn func(idx int, rec *Rec) bool, anchor func(ev [16]byte, visitor [8]byte, t int64)) error {
	frames, start, err := openFileFrames(fi)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var d dict
	var rec Rec
	_, err = walkFrames(frames, start, &d, frameVisitor{
		rec: func(idx int, p []byte) bool {
			if decodeRec(p, start, &d, &rec) != nil {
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

// openFileFrames reads the frames of fi; a compressed file whose .raw file is
// missing is read as its .z sibling ("compressed meanwhile").
func openFileFrames(fi *fileInfo) ([]byte, int64, error) {
	frames, _, _, start, err := readFrames(fi.path)
	if err != nil && fi.raw && errors.Is(err, os.ErrNotExist) {
		// compressed meanwhile
		frames, _, _, start, err = readFrames(strings.TrimSuffix(fi.path, ".raw") + ".z")
	}
	return frames, start, err
}

// anchorVisitor builds the frame visitor that reports the visitor key of an
// anchor frame from the dictionary; nil without an anchor callback.
func anchorVisitor(d *dict, anchor func(ev [16]byte, visitor [8]byte, t int64)) func(ev [16]byte, vid uint64, t int64) {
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

// ---------------------------------------------------------------- filters

// Filter selects records (queryRequests parameters; zero values match all).
type Filter struct {
	Site        string
	Path        string
	Rule        string
	Outcome     int // -1 any
	StatusClass int // -1 any, else 1..5
	Country     string
	BotCategory int // -1 any
	Bot         int // -1 any, else the compact id
	Verif       int // -1 any, else 1..4
	Visitor     *[8]byte
	IP          netip.Addr // invalid: any
	UserAgent   string     // lower case; part of the value (FEAT-11)
}

// rawMatchesTemplate reports whether a real (redacted) path has the path
// template tpl (FEAT-11: the top lists show templates, the records real paths).
// The segment count is compared first, so most records skip the templating.
func rawMatchesTemplate(path, tpl string) bool {
	return strings.Count(path, "/") == strings.Count(tpl, "/") && pathtpl.Template(path) == tpl
}

// AnyFilter matches every record.
func AnyFilter() Filter {
	return Filter{Outcome: -1, StatusClass: -1, BotCategory: -1, Bot: -1, Verif: -1}
}

func (f *Filter) match(r *Rec) bool {
	return f.matchDimensions(r) && f.matchTaxonomy(r) && f.matchVisitor(r)
}

// matchDimensions compares the site, path and rule dimensions.
func (f *Filter) matchDimensions(r *Rec) bool {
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

// matchTaxonomy compares the outcome, status class and country dimensions.
func (f *Filter) matchTaxonomy(r *Rec) bool {
	if f.Outcome >= 0 && int(r.Outcome) != f.Outcome {
		return false
	}
	if f.StatusClass > 0 && int(r.Status/100) != f.StatusClass {
		return false
	}
	if f.Country != "" && countryOf(r) != f.Country {
		return false
	}
	return true
}

// matchVisitor compares the bot and visitor dimensions.
func (f *Filter) matchVisitor(r *Rec) bool {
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

func countryOf(r *Rec) string {
	if r.Country[0] < 'A' || r.Country[0] > 'Z' || r.Country[1] < 'A' || r.Country[1] > 'Z' {
		return "ZZ"
	}
	return string(r.Country[:])
}

// ParseVisitor parses a v1- visitor key.
func ParseVisitor(s string) (*[8]byte, bool) {
	if !cr.ValidVisitorKey(s) {
		return nil, false
	}
	var v [8]byte
	if _, err := hex.Decode(v[:], []byte(s[3:])); err != nil {
		return nil, false
	}
	return &v, true
}

// ---------------------------------------------------------------- wire form

const wireTime = "2006-01-02T15:04:05.000Z"

// FormatMs renders a ms time as a Timestamp with milliseconds.
func FormatMs(ms int64) string { return time.UnixMilli(ms).UTC().Format(wireTime) }

// Wire turns a record into the RequestRecord of the API.
func (r *Ring) Wire(x *Rec) cr.Record {
	return wire(x, r.bots())
}

func wire(x *Rec, bn BotNames) cr.Record {
	out := cr.Record{T: FormatMs(x.T), Site: x.Site, Host: x.Host, Path: x.Path, PathKind: "template", Method: Methods[x.Method],
		Status: int(x.Status), Outcome: cr.Outcomes[x.Outcome], AnomalyScore: int(x.Score), Country: countryOf(x), ASN: x.ASN,
		NetClass: NetClasses[x.NetClass&15], Browser: pick(cm.BrowserFamilies, x.Browser), OS: pick(cm.OSFamilies, x.OS),
		Device: pick(cm.DeviceClasses, x.Device), BotCategory: pick(cm.BotCategories, x.BotCat), Referrer: x.Ref,
		DurationMS: durMS(x.Dur), BytesOut: x.BytesOut, PageView: x.PageView, Visitor: cr.VisitorPrefix + hex.EncodeToString(x.Visitor[:])}
	if x.IP.IsValid() {
		out.IP = x.IP.String()
	}
	out.UserAgent = x.UA
	if x.PathRaw {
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
	for i := uint8(0); i < x.NRules; i++ {
		out.Rules = append(out.Rules, x.Rules[i])
	}
	if x.HasEvent {
		out.EventID = formatUUID(x.EventID)
	}
	if x.HasBot {
		out.Bot = botName(bn, x.Bot)
		if x.Verif >= 1 && int(x.Verif) <= len(bots.Verifications) {
			out.Verification = bots.Verifications[x.Verif-1]
		}
	}
	return out
}

func botName(bn BotNames, id uint16) string {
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

// durMS is the upper bound of a latency bucket (the overflow bucket
// reports the last finite bound).
func durMS(b uint8) float64 {
	i := int(b)
	if i >= cm.HistogramBuckets-1 {
		i = cm.HistogramBuckets - 2
	}
	return cm.BucketBound(i)
}

// ---------------------------------------------------------------- queryRequests

// QueryParams of queryRequests.
type QueryParams struct {
	From, To time.Time
	Filter   Filter
	Cursor   string
	Limit    int
	// MaxWindow and MaxScan: 6 h and 100000 for the dashboard, 1 h and
	// 10000 for the agent API.
	MaxWindow time.Duration
	MaxScan   int
}

type cursor struct {
	start int64
	idx   int
}

func parseCursor(s string) (cursor, bool) {
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return cursor{}, false
	}
	st, err1 := strconv.ParseInt(a, 36, 64)
	i, err2 := strconv.ParseInt(b, 36, strconv.IntSize) // the index is an int
	if err1 != nil || err2 != nil || st <= 0 || i < 0 {
		return cursor{}, false
	}
	return cursor{st, int(i)}, true
}

func (c cursor) String() string {
	return strconv.FormatInt(c.start, 36) + "." + strconv.FormatInt(int64(c.idx), 36)
}

// queryPage is the state of one queryRequests page scan: the ring, the page
// being filled, the files of the range newest first, the scanned record
// count and the bot names of the wire form.
type queryPage struct {
	r       *Ring
	page    *cr.Page
	files   []fileInfo
	p       QueryParams
	bn      BotNames
	scanned int
}

// Query answers queryRequests: matching records newest first (by segment,
// then by order within it), at most MaxScan records read per call, then
// scan_capped with a cursor.
func (r *Ring) Query(ctx context.Context, p QueryParams, now time.Time) (cr.Page, error) {
	p, cur, err := r.queryParams(p, now)
	if err != nil {
		return cr.Page{}, err
	}
	if err := r.wait(ctx); err != nil {
		return cr.Page{}, err
	}
	defer r.unlock()
	r.Flush()
	q := r.newQueryPage(p)
	if err := q.scan(ctx, cur); err != nil {
		return cr.Page{}, err
	}
	return *q.page, nil
}

// queryParams applies the defaults and validates the parameters of a query.
func (r *Ring) queryParams(p QueryParams, now time.Time) (QueryParams, cursor, error) {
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
		return p, cursor{}, &ErrInvalid{"from", "from muss vor to liegen"}
	}
	if p.To.Sub(p.From) > p.MaxWindow {
		return p, cursor{}, &ErrInvalid{"from", fmt.Sprintf("höchstens %s auf einmal", hoursText(p.MaxWindow))}
	}
	if lo, _ := r.Window(now); p.From.Before(lo.Add(-time.Minute)) {
		return p, cursor{}, &ErrInvalid{"from", "nur die letzten " + hoursText(time.Duration(r.cfg.KeepHours)*time.Hour)}
	}
	var cur cursor
	if p.Cursor != "" {
		c, ok := parseCursor(p.Cursor)
		if !ok {
			return p, cursor{}, &ErrInvalid{"cursor", "unbekannter Cursor"}
		}
		cur = c
	}
	return p, cur, nil
}

// newQueryPage prepares the page of one query: the files of the range,
// newest first, and the page header with the covered-from mark.
func (r *Ring) newQueryPage(p QueryParams) *queryPage {
	from, to := p.From.UnixMilli(), p.To.UnixMilli()
	files := r.snapshot(kindSeg, from, to)
	sort.Slice(files, func(i, j int) bool { return files[i].start > files[j].start })
	page := cr.Page{From: FormatMs(from), To: FormatMs(to), Items: []cr.Record{}, SampleRate: 1, KeepHours: r.cfg.KeepHours}
	if c := r.coveredFrom(); c > 0 {
		k := FormatMs(c)
		page.KeptFrom = &k
	}
	return &queryPage{r: r, page: &page, files: files, p: p, bn: r.bots()}
}

// scan walks the files newest first and fills the page: matching records
// up to the limit, or the scan cap and the continuation cursor. A
// cancelled context ends the scan with its error.
func (q *queryPage) scan(ctx context.Context, cur cursor) error {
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
		cur = cursor{}
	}
	q.page.Scanned = q.scanned
	return nil
}

// fileRecords decodes the records of f up to the cursor; ok is false when
// the file cannot be read (skipped, like an empty file).
func (q *queryPage) fileRecords(f *fileInfo, cur cursor) ([]Rec, bool) {
	var recs []Rec
	hi := -1
	if cur.start == f.start {
		hi = cur.idx
	}
	err := q.r.load(f, func(idx int, x *Rec) bool {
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
func (q *queryPage) scanRecords(fi int, f *fileInfo, recs []Rec, lo int, from, to int64) bool {
	for i := len(recs) - 1; i >= lo; i-- {
		x := &recs[i]
		q.scanned++
		if x.T < from || x.T >= to || !q.p.Filter.match(x) {
			continue
		}
		q.page.Items = append(q.page.Items, wire(x, q.bn))
		if len(q.page.Items) == q.p.Limit {
			if i > 0 || fi < len(q.files)-1 {
				c := cursor{f.start, i}.String()
				if i == 0 {
					c = cursor{nextStart(q.files, fi), 1 << 30}.String()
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
func (q *queryPage) capCursor(start int64, idx int) {
	c := cursor{start, idx}.String()
	q.page.NextCursor, q.page.ScanCapped = &c, true
	q.page.Scanned = q.scanned
}

func nextStart(files []fileInfo, i int) int64 {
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
