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
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// RequestRing keeps single requests in segment files, written by one goroutine (run).
// It outlives a reload.
type RequestRing struct {
	// dependencies
	cfg RequestRingConfig

	// instantiated
	dir     string
	waiting chan reqring.RequestEntry // for the writer
	memory  *memoryRing

	// state
	servedLog   atomic.Pointer[servedLog] // nil until Tee
	servedFiles servedLogFiles
	dropped     atomic.Int64
	written     atomic.Int64
	sampledOut  atomic.Int64 // records left out by sampling
	pinned      atomic.Int64
	logs        ratelog.Group

	filesLock sync.Mutex
	files     []*segmentFile // by start, oldest first
	fileBytes int64          // sum of file sizes

	// forgetLock serialises ForgetIP: two erasures rewriting the same
	// segment at once would each start from the old file, and the later
	// rename would bring back the address the earlier one erased.
	forgetLock sync.Mutex

	botNames reqring.BotNames

	// queryLock: one query at a time per gateway.
	queryLock chan struct{}
	// breakdownCache keeps the last breakdown scans (every dimension at once).
	breakdownCacheLock sync.Mutex
	breakdownCache     []*cachedBreakdown

	// state of the writer, only for its goroutine
	openSampled      *segmentWriter
	openPinned       *segmentWriter
	sampleLevel      uint8
	lastClosedSize   int64   // compressed size of the last closed segment (at its level)
	lastClosedLevel  uint8   // its level
	rawRatio         float64 // raw/compressed of the last close
	visitorKeyDay    int64
	visitorKeyMAC    hash.Hash
	pinnedVisitors   map[[8]byte]pinnedSpan
	visitorKeys      map[netip.Prefix][8]byte
	lastSampledStart int64
	lastPinStart     int64
	pinHour          int64
	pinCount         int
	scratchRecord    ringRecord
	userAgents       map[string]string

	// lifecycle
	closing        chan *segmentFile
	compressing    sync.WaitGroup
	cancel         context.CancelFunc
	done           chan struct{}
	started        atomic.Bool
	stageLock      sync.Mutex // guards the step to started and to closed
	closed         bool       // the writer has taken its last entry
	closeOnce      sync.Once
	flushRequests  chan chan struct{}
	forgetRequests chan chan struct{}
}

type RequestRingConfig struct {
	// StoragePath: the ring lives in StoragePath/requests.
	StoragePath string
	KeepHours   int
	// PinKeepHours bounds pinned context segments (FEAT-12, FEAT-11); 0: KeepHours.
	PinKeepHours int
	MaxBytes     int64
	// RawPath reports whether records of a host keep the redacted real path
	// (the gateway: always, FEAT-11); nil: templates only (tests).
	RawPath func(host string) bool
	// RobotsDisallowed reports whether bot's robots.txt group of site disallows path
	// (observation only); nil: unknown.
	RobotsDisallowed func(site string, bot uint16, path string) bool
	// OnServedHere, when set, receives every request served by this node (never
	// foreign requests from AddForeign). Must be non-blocking (FEAT-11, RFC-0145).
	OnServedHere func(reqring.RequestEntry)
	Log          *slog.Logger
	Now          func() time.Time
	// MemBytes of the in-memory context ring (default ContextRingBytes).
	MemBytes int
}

// Bounds of the writer.
const (
	// writerQueueSize: entries waiting for the writer; a full channel drops.
	writerQueueSize = 16384
	// maxPinsPerHour: incidents and alerts whose context is kept unsampled
	// (pinned) per hour; later ones in the same hour use the sampled ring.
	maxPinsPerHour = 120
	// maxLevel: the lowest sample rate is 1/2^maxLevel.
	maxLevel = 12
	// tick of the writer: flush, rotation, retention, cap.
	tick = time.Second
)

// RingStats are the size of the ring and what became of the requests since the start.
type RingStats struct {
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

// NewRequestRing opens the ring directory: stale temp files are removed, raw files
// left by a crash are closed (compressed), closed files are indexed.
func NewRequestRing(cfg RequestRingConfig) (*RequestRing, error) {
	cfg.applyDefaults()
	r := newEmptyRequestRing(cfg)
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	r.indexDir(ents)
	r.sortFiles()
	r.loadServedIndex()
	r.seedWatermarks()
	r.retain(cfg.Now())
	return r, nil
}

// applyDefaults fills a config with the values a zero field stands for.
func (cfg *RequestRingConfig) applyDefaults() {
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

// newEmptyRequestRing allocates a RequestRing with its channels, maps and in-memory context
// ring; the directory is opened by New.
func newEmptyRequestRing(cfg RequestRingConfig) *RequestRing {
	return &RequestRing{cfg: cfg, dir: filepath.Join(cfg.StoragePath, reqring.Dir), waiting: make(chan reqring.RequestEntry, writerQueueSize), queryLock: make(chan struct{}, 1), memory: newMemoryRing(cfg.MemBytes),
		pinnedVisitors: map[[8]byte]pinnedSpan{}, visitorKeys: map[netip.Prefix][8]byte{}, closing: make(chan *segmentFile, 64), done: make(chan struct{}), flushRequests: make(chan chan struct{}), forgetRequests: make(chan chan struct{}), rawRatio: 4, userAgents: map[string]string{}}
}

// SetKeepHours bounds the ages as RequestRingConfig does, and deletes what is older now.
// Only before Start.
func (r *RequestRing) SetKeepHours(keep, pins int) {
	r.cfg.KeepHours, r.cfg.PinKeepHours = keep, pins
	r.cfg.applyDefaults()
	r.retain(r.cfg.Now())
}

// indexDir reads the ring directory: stale temp files are removed, raw files
// left by a crash are compressed, closed files are indexed, and unreadable
// files are removed with a warning.
func (r *RequestRing) indexDir(ents []os.DirEntry) {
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
		_, _, raw, ok := parseSegmentFileName(name)
		if !ok || !e.Type().IsRegular() || indexed[p] {
			continue
		}
		fi, err := openSegmentFile(p, raw)
		if err != nil {
			r.cfg.Log.Warn("request ring: unreadable segment removed", "file", name, "err", err)
			os.Remove(p)
			continue
		}
		indexed[fi.path] = true
		r.files = append(r.files, fi)
		r.fileBytes += fi.size
	}
}

// openSegmentFile indexes one directory entry, compressing a raw segment left
// by a crash.
func openSegmentFile(p string, raw bool) (*segmentFile, error) {
	if raw {
		return compressSegment(p)
	}
	return openClosedSegment(p)
}

func (r *RequestRing) sortFiles() {
	sort.SliceStable(r.files, func(i, j int) bool { return r.files[i].start < r.files[j].start })
}

// seedWatermarks sets the start of the last segment and pinned segment and
// the sampling level from the files found at the start.
func (r *RequestRing) seedWatermarks() {
	for _, f := range r.files {
		if f.kind == kindSampled {
			r.lastSampledStart = max(r.lastSampledStart, f.start)
		} else {
			r.lastPinStart = max(r.lastPinStart, f.start)
		}
	}
	// The newest closed segment seeds the sampling level.
	for i := len(r.files) - 1; i >= 0; i-- {
		if f := r.files[i]; f.kind == kindSampled {
			r.lastClosedSize, r.lastClosedLevel, r.sampleLevel = f.size, f.level, f.level
			break
		}
	}
}

// Add hands one request to the writer; never blocks. A full channel drops
// the record and counts it (RingStats.Dropped).
func (r *RequestRing) Add(e *reqring.RequestEntry) {
	if fn := r.cfg.OnServedHere; fn != nil {
		// By value, so that the RequestEntry stays on the stack (hot-path zero-alloc
		// invariant).
		fn(*e)
	}
	t := r.servedLog.Load()
	if t == nil {
		select {
		case r.waiting <- *e:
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
	case r.waiting <- x:
	default:
		r.dropped.Add(1)
	}
}

// Backlog is how many entries wait for the writer, and how many fit.
func (r *RequestRing) Backlog() (waiting, room int) { return len(r.waiting), cap(r.waiting) }

// AddForeign hands over a request another node of the group served: it is
// written like one of this node, and not told on.
func (r *RequestRing) AddForeign(e *reqring.RequestEntry) {
	x := *e
	x.Seq = 0 // the number counts on the node that served it, not here
	select {
	case r.waiting <- x:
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
func (r *RequestRing) AddForeignWait(ctx context.Context, rows []reqring.RequestEntry) int {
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
func (r *RequestRing) offer(x *reqring.RequestEntry) (taken, closed bool) {
	r.stageLock.Lock()
	defer r.stageLock.Unlock()
	if r.closed || len(r.waiting) >= cap(r.waiting)/2 {
		return false, r.closed
	}
	select {
	case r.waiting <- *x:
		return true, false
	default:
		return false, false
	}
}

// Start runs the writer and the closer until ctx ends or Close.
func (r *RequestRing) Start(ctx context.Context) {
	r.stageLock.Lock()
	defer r.stageLock.Unlock()
	if r.closed || !r.started.CompareAndSwap(false, true) {
		return
	}
	ctx, r.cancel = context.WithCancel(ctx)
	r.compressing.Add(1)
	go func() {
		defer r.compressing.Done()
		for fi := range r.closing {
			r.compressClosed(fi)
		}
	}()
	go r.run(ctx)
}

// beforeStart does work of the writer in the goroutine of the caller, as long as
// there is no writer: a group asks and erases before the ring starts. False when
// the writer runs, which has to do it then. After the end there is nothing to do.
func (r *RequestRing) beforeStart(work func()) bool {
	r.stageLock.Lock()
	defer r.stageLock.Unlock()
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
func (r *RequestRing) Close() error {
	r.closeOnce.Do(r.close)
	return nil
}

func (r *RequestRing) close() {
	if r.beforeStart(func() {
		r.closed = true
		r.drain()
		r.finish()
		close(r.closing)
		for fi := range r.closing {
			r.compressClosed(fi)
		}
	}) {
		return
	}
	r.cancel()
	<-r.done
	r.compressing.Wait()
}

// Flush makes everything the writer has received readable (tests and
// queries of the open segment use the flushed bytes).
func (r *RequestRing) Flush() {
	if r.beforeStart(func() {
		r.drain()
		r.flushOpen()
	}) {
		return
	}
	c := make(chan struct{})
	select {
	case r.flushRequests <- c:
		<-c
	case <-r.done:
	}
}

func (r *RequestRing) run(ctx context.Context) {
	defer close(r.done)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case e := <-r.waiting:
			r.writeEntry(&e)
		case <-t.C:
			r.drain()
			r.housekeep(r.cfg.Now())
		case c := <-r.flushRequests:
			r.drain()
			r.flushOpen()
			close(c)
		case c := <-r.forgetRequests:
			r.drain()
			r.closeOpen()
			close(c)
		case <-ctx.Done():
			r.stageLock.Lock()
			r.closed = true
			r.stageLock.Unlock()
			r.drain()
			r.finish()
			close(r.closing)
			return
		}
	}
}

// drain handles every waiting entry.
func (r *RequestRing) drain() {
	for {
		select {
		case e := <-r.waiting:
			r.writeEntry(&e)
		default:
			return
		}
	}
}

func (r *RequestRing) finish() {
	for _, s := range []**segmentWriter{&r.openSampled, &r.openPinned} {
		if *s != nil {
			r.closeSegment(*s)
			*s = nil
		}
	}
	r.saveServed()
}

// visitorKey computes the daily visitor key of a client address (contract
// requests.VisitorKey: HMAC-SHA256 over the client key, IPv4 address or
// IPv6 /64, with the daily key; the first 8 bytes).
func (r *RequestRing) visitorKey(a netip.Addr, now time.Time) [8]byte {
	day := now.UTC().Unix() / 86400
	if r.visitorKeyMAC == nil || day != r.visitorKeyDay {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			panic(err)
		}
		r.visitorKeyMAC, r.visitorKeyDay = hmac.New(sha256.New, k), day
		clear(k)
		clear(r.visitorKeys)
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
	// most maxVisitorKeys; the cache starts over when full and at 00:00 UTC).
	if v, ok := r.visitorKeys[p]; ok {
		return v
	}
	defer func() {
		if len(r.visitorKeys) >= maxVisitorKeys {
			clear(r.visitorKeys)
		}
		r.visitorKeys[p] = out
	}()
	var buf [96]byte
	b := append(buf[:0], visitorDomain...)
	b = p.AppendTo(b)
	r.visitorKeyMAC.Reset()
	r.visitorKeyMAC.Write(b)
	var sum [sha256.Size]byte
	copy(out[:], r.visitorKeyMAC.Sum(sum[:0]))
	return out
}

// maxVisitorKeys bounds the visitor key cache of the writer (about 4 MiB).
const maxVisitorKeys = 1 << 16

// visitorDomain equals the HMAC domain of contract requests.VisitorKey.
const visitorDomain = "schild-visitor-v1\x00"

// RingStats returns the current figures.
func (r *RequestRing) Stats() RingStats {
	r.filesLock.Lock()
	s := RingStats{Files: len(r.files), Bytes: r.fileBytes, MaxBytes: r.cfg.MaxBytes, KeepHours: r.cfg.KeepHours, SampleRate: 1}
	for _, f := range r.files {
		if f.kind == kindSampled {
			if s.Oldest == 0 {
				s.Oldest = f.min
			}
			if f.open {
				s.SampleRate = f.rate()
			}
		}
	}
	r.filesLock.Unlock()
	s.Written, s.Dropped, s.Sampled, s.Pinned = r.written.Load(), r.dropped.Load(), r.sampledOut.Load(), r.pinned.Load()
	s.MemBytes = r.memory.bytes()
	return s
}

// Dropped is the number of records lost to a full writer channel.
func (r *RequestRing) Dropped() int64 { return r.dropped.Load() }

var _ reqring.Requests = (*RequestRing)(nil)
