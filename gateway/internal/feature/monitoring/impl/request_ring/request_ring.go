package request_ring

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// Bounds of the writer.
const (
	// ChanSize: entries waiting for the writer; a full channel drops.
	ChanSize = 16384
	// MaxPinsPerHour: incidents and alerts whose context is kept unsampled
	// (pinned) per hour; later ones in the same hour use the sampled ring.
	MaxPinsPerHour = 120
	// maxLevel: the lowest sample rate is 1/2^maxLevel.
	maxLevel = 12
	// tick of the writer: flush, rotation, retention, cap.
	tick = time.Second
)

// Config of the ring.
type Config struct {
	// StoragePath: the ring lives in StoragePath/requests.
	StoragePath string
	KeepHours   int
	// PinKeepHours bounds pinned context segments (FEAT-12, FEAT-11); 0: KeepHours.
	PinKeepHours int
	MaxBytes     int64
	// RawPath reports whether records of a host keep the redacted real path
	// (the gateway: always, FEAT-11); nil: templates only (tests).
	RawPath func(host string) bool
	// Robots reports whether bot's robots.txt group of site disallows path
	// (observation only); nil: unknown.
	Robots func(site string, bot uint16, path string) bool
	// OnLocal, when set, receives every request served by this node (never
	// foreign requests from AddForeign). Must be non-blocking (FEAT-11, RFC-0145).
	OnLocal func(reqring.Entry)
	Log     *slog.Logger
	Now     func() time.Time
	// MemBytes of the in-memory context ring (default ContextRingBytes).
	MemBytes int
}

// Ring is the request ring.
//
// File layout inside this package:
//   - ring.go: Ring state, Config, New, Add and the writer/closer lifecycle
//   - ringwrite.go: record building and the writer's segment, retention and
//     housekeeping work
//   - ringpin.go: pinned context segments, the served log (teeBuf) and Stats
type Ring struct {
	// tee: see Tee.
	tee atomic.Pointer[teeBuf]
	// served: the state of the served log on disk (served.go).
	served  servedState
	cfg     Config
	dir     string
	ch      chan reqring.Entry
	dropped atomic.Int64
	written atomic.Int64
	sampled atomic.Int64 // records left out by sampling
	pinned  atomic.Int64
	logs    ratelog.Group

	mu    sync.Mutex
	files []*fileInfo // by start, oldest first
	bytes int64       // sum of file sizes

	// forgetMu serialises ForgetIP: two erasures rewriting the same
	// segment at once would each start from the old file, and the later
	// rename would bring back the address the earlier one erased.
	forgetMu sync.Mutex

	mem *memRing

	botNames reqring.BotNames

	// qsem: one query at a time per gateway.
	qsem chan struct{}
	// bdCache keeps the last breakdown scans (every dimension at once).
	bdMu    sync.Mutex
	bdCache []*bdEntry

	// writer state (writer goroutine only)
	seg          *segWriter
	pin          *segWriter
	level        uint8
	lastZ        int64   // compressed size of the last closed segment (at its level)
	lastLevel    uint8   // its level
	rawRatio     float64 // raw/compressed of the last close
	keyDay       int64
	mac          hash.Hash
	pins         map[[8]byte]pinState
	vkeys        map[netip.Prefix][8]byte
	lastSegStart int64
	lastPinStart int64
	pinHour      int64
	pinCount     int
	closing      chan *fileInfo
	wg           sync.WaitGroup
	cancel       context.CancelFunc
	done         chan struct{}
	started      atomic.Bool
	stageMu      sync.Mutex // guards the step to started and to closed
	closed       bool       // the writer has taken its last entry
	closeOnce    sync.Once
	flushReq     chan chan struct{}
	forgetReq    chan chan struct{}
	scratch      Rec
	uas          map[string]string
}

type pinState struct{ from, until int64 }

// New opens the ring directory: stale temp files are removed, raw files
// left by a crash are closed (compressed), closed files are indexed.
func New(cfg Config) (*Ring, error) {
	applyDefaults(&cfg)
	r := newRing(cfg)
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	r.indexDir(ents)
	r.sortFiles()
	r.loadSeqIndex()
	r.seedWatermarks()
	r.retain(cfg.Now())
	return r, nil
}

// applyDefaults fills a config with the values a zero field stands for.
func applyDefaults(cfg *Config) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.KeepHours <= 0 || cfg.KeepHours > cr.MaxKeepHours {
		cfg.KeepHours = cr.MaxKeepHours
	}
	if cfg.PinKeepHours <= 0 {
		cfg.PinKeepHours = cfg.KeepHours
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = cr.DefaultMaxSizeMB << 20
	}
	if cfg.MemBytes <= 0 {
		cfg.MemBytes = cr.ContextRingBytes
	}
}

// newRing allocates a Ring with its channels, maps and in-memory context
// ring; the directory is opened by New.
func newRing(cfg Config) *Ring {
	return &Ring{cfg: cfg, dir: filepath.Join(cfg.StoragePath, reqring.Dir), ch: make(chan reqring.Entry, ChanSize), qsem: make(chan struct{}, 1), mem: newMemRing(cfg.MemBytes),
		pins: map[[8]byte]pinState{}, vkeys: map[netip.Prefix][8]byte{}, closing: make(chan *fileInfo, 64), done: make(chan struct{}), flushReq: make(chan chan struct{}), forgetReq: make(chan chan struct{}), rawRatio: 4, uas: map[string]string{}}
}

// indexDir reads the ring directory: stale temp files are removed, raw files
// left by a crash are compressed, closed files are indexed, and unreadable
// files are removed with a warning.
func (r *Ring) indexDir(ents []os.DirEntry) {
	// indexed: a crash between writing seg-N.z and removing seg-N.raw
	// leaves both; compressing the raw file rewrites seg-N.z, which must
	// then not be indexed a second time (ReadDir lists .raw before .z).
	indexed := map[string]bool{}
	for _, e := range ents {
		name := e.Name()
		p := filepath.Join(r.dir, name)
		if strings.HasSuffix(name, ".tmp") {
			os.Remove(p)
			continue
		}
		_, _, raw, ok := parseName(name)
		if !ok || !e.Type().IsRegular() || indexed[p] {
			continue
		}
		fi, err := openIndexFile(p, raw)
		if err != nil {
			r.cfg.Log.Warn("request ring: unreadable segment removed", "file", name, "err", err)
			os.Remove(p)
			continue
		}
		indexed[fi.path] = true
		r.files = append(r.files, fi)
		r.bytes += fi.size
	}
}

// openIndexFile indexes one directory entry, compressing a raw segment left
// by a crash.
func openIndexFile(p string, raw bool) (*fileInfo, error) {
	if raw {
		return compressFile(p)
	}
	return zInfo(p)
}

func (r *Ring) sortFiles() {
	sort.SliceStable(r.files, func(i, j int) bool { return r.files[i].start < r.files[j].start })
}

// seedWatermarks sets the start of the last segment and pinned segment and
// the sampling level from the files found at New.
func (r *Ring) seedWatermarks() {
	for _, f := range r.files {
		if f.kind == kindSeg {
			r.lastSegStart = max(r.lastSegStart, f.start)
		} else {
			r.lastPinStart = max(r.lastPinStart, f.start)
		}
	}
	// The newest closed segment seeds the sampling level.
	for i := len(r.files) - 1; i >= 0; i-- {
		if f := r.files[i]; f.kind == kindSeg {
			r.lastZ, r.lastLevel, r.level = f.size, f.level, f.level
			break
		}
	}
}

// Add hands one request to the writer; never blocks. A full channel drops
// the record and counts it (Stats.Dropped).
func (r *Ring) Add(e *reqring.Entry) {
	if fn := r.cfg.OnLocal; fn != nil {
		// By value, so that the Entry stays on the stack (hot-path zero-alloc
		// invariant).
		fn(*e)
	}
	t := r.tee.Load()
	if t == nil {
		select {
		case r.ch <- *e:
		default:
			r.dropped.Add(1)
		}
		return
	}
	// A node of a group numbers what it serves: the number goes into the
	// served log and into the record on disk.
	x := *e
	x.Seq = t.add(e)
	select {
	case r.ch <- x:
	default:
		r.dropped.Add(1)
	}
}

// Backlog is how many entries wait for the writer, and how many fit.
func (r *Ring) Backlog() (waiting, room int) { return len(r.ch), cap(r.ch) }

// AddForeign hands over a request another node of the group served: it is
// written like one of this node, and not told on.
func (r *Ring) AddForeign(e *reqring.Entry) {
	x := *e
	x.Seq = 0 // the number counts on the node that served it, not here
	select {
	case r.ch <- x:
	default:
		r.dropped.Add(1)
	}
}

// AddForeignWait is AddForeign for a caller that is not in the request path
// and may wait: it hands over rows in order while the writer keeps up, and
// waits for it otherwise, so a burst of another node's requests is not
// dropped at a full queue. It uses the lower half of the queue only; the
// upper half stays free for the requests this node serves itself, which are
// never made to wait. It returns how many rows it handed over; fewer than
// len(rows) when ctx ended first or the ring closes: the caller asks again for
// what was not taken, so a row nobody would write must not count as taken.
func (r *Ring) AddForeignWait(ctx context.Context, rows []reqring.Entry) int {
	for i := range rows {
		x := rows[i]
		x.Seq = 0 // the number counts on the node that served it, not here
		for {
			taken, closed := r.offer(&x)
			if taken {
				break
			}
			if closed {
				return i
			}
			select {
			case <-ctx.Done():
				return i
			case <-time.After(2 * time.Millisecond):
			}
		}
	}
	return len(rows)
}

// offer hands over x while the lower half of the queue has room. The lock makes
// what it takes a part of the writer's last drain.
func (r *Ring) offer(x *reqring.Entry) (taken, closed bool) {
	r.stageMu.Lock()
	defer r.stageMu.Unlock()
	if r.closed || len(r.ch) >= cap(r.ch)/2 {
		return false, r.closed
	}
	select {
	case r.ch <- *x:
		return true, false
	default:
		return false, false
	}
}

// Start runs the writer and the closer until ctx ends or Close.
func (r *Ring) Start(ctx context.Context) {
	r.stageMu.Lock()
	defer r.stageMu.Unlock()
	if r.closed || !r.started.CompareAndSwap(false, true) {
		return
	}
	ctx, r.cancel = context.WithCancel(ctx)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for fi := range r.closing {
			r.closeFile(fi)
		}
	}()
	go r.run(ctx)
}

// beforeStart does work of the writer in the goroutine of the caller, as long as
// there is no writer: a group asks and erases before the ring starts. False when
// the writer runs, which has to do it then. After the end there is nothing to do.
func (r *Ring) beforeStart(work func()) bool {
	r.stageMu.Lock()
	defer r.stageMu.Unlock()
	if r.started.Load() {
		return false
	}
	if !r.closed {
		work()
	}
	return true
}

// Close stops the writer, closes the open segments and waits for the
// compression of every closed one.
func (r *Ring) Close() error {
	r.closeOnce.Do(r.close)
	return nil
}

func (r *Ring) close() {
	if r.beforeStart(func() {
		r.closed = true
		r.drain()
		r.finish()
		close(r.closing)
		for fi := range r.closing {
			r.closeFile(fi)
		}
	}) {
		return
	}
	r.cancel()
	<-r.done
	r.wg.Wait()
}

// Flush makes everything the writer has received readable (tests and
// queries of the open segment use the flushed bytes).
func (r *Ring) Flush() {
	if r.beforeStart(func() {
		r.drain()
		r.flushOpen()
	}) {
		return
	}
	c := make(chan struct{})
	select {
	case r.flushReq <- c:
		<-c
	case <-r.done:
	}
}

func (r *Ring) run(ctx context.Context) {
	defer close(r.done)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case e := <-r.ch:
			r.handle(&e)
		case <-t.C:
			r.drain()
			r.housekeep(r.cfg.Now())
		case c := <-r.flushReq:
			r.drain()
			r.flushOpen()
			close(c)
		case c := <-r.forgetReq:
			r.drain()
			r.closeOpen()
			close(c)
		case <-ctx.Done():
			r.stageMu.Lock()
			r.closed = true
			r.stageMu.Unlock()
			r.drain()
			r.finish()
			close(r.closing)
			return
		}
	}
}

// drain handles every waiting entry.
func (r *Ring) drain() {
	for {
		select {
		case e := <-r.ch:
			r.handle(&e)
		default:
			return
		}
	}
}

func (r *Ring) finish() {
	for _, s := range []**segWriter{&r.seg, &r.pin} {
		if *s != nil {
			r.closeSeg(*s)
			*s = nil
		}
	}
	r.saveServed()
}

// ---------------------------------------------------------------- writer

// visitorKey computes the daily visitor key of a client address (contract
// requests.VisitorKey: HMAC-SHA256 over the client key, IPv4 address or
// IPv6 /64, with the daily key; the first 8 bytes).
func (r *Ring) visitorKey(a netip.Addr, now time.Time) [8]byte {
	day := now.UTC().Unix() / 86400
	if r.mac == nil || day != r.keyDay {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			panic(err)
		}
		r.mac, r.keyDay = hmac.New(sha256.New, k), day
		clear(k)
		clear(r.vkeys)
	}
	var out [8]byte
	if !a.IsValid() {
		return out
	}
	a = a.Unmap()
	p := netip.PrefixFrom(a, a.BitLen())
	if a.Is6() {
		p, _ = a.Prefix(64)
	}
	// The keys of recent clients are cached for the day (memory only, at
	// most maxVKeys; the cache starts over when full and at 00:00 UTC).
	if v, ok := r.vkeys[p]; ok {
		return v
	}
	defer func() {
		if len(r.vkeys) >= maxVKeys {
			clear(r.vkeys)
		}
		r.vkeys[p] = out
	}()
	var buf [96]byte
	b := append(buf[:0], visitorDomain...)
	b = p.AppendTo(b)
	r.mac.Reset()
	r.mac.Write(b)
	var sum [sha256.Size]byte
	copy(out[:], r.mac.Sum(sum[:0]))
	return out
}

// maxVKeys bounds the visitor key cache of the writer (about 4 MiB).
const maxVKeys = 1 << 16

// visitorDomain equals the HMAC domain of contract requests.VisitorKey.
const visitorDomain = "schild-visitor-v1\x00"
