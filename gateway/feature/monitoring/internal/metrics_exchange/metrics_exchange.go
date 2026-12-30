package metrics_exchange

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

const (
	askMetrics = "metrics"
	// metricsEvery is how often a gateway asks; a chart of the group lags
	// by this plus the step of its ring.
	metricsEvery = 10 * time.Second
	// metricsPage bounds the buckets of one answer, metricsRounds the
	// questions per ring and member in one round (a node that returns
	// catches up over several rounds), metricsBucketBytes one bucket, and
	// metricsAnswerBytes what the answering side puts into one answer.
	metricsPage        = 60
	metricsRounds      = 4
	metricsBucketBytes = 512 << 10
	metricsAnswerBytes = 4 << 20
	// metricsFresh is how long after its end a bucket may still change on
	// the node that wrote it (a restart inside the bucket merges two
	// parts), so it is asked for again that long.
	metricsFresh = 30 * time.Second
	// metricsWalk bounds the pages of its own ring a node reads for one
	// answer.
	metricsWalk = 8
)

type metricsQuestion struct {
	Res string `json:"res"`
	// From is the start of the first bucket wanted, unix seconds; 0: the
	// oldest the ring holds.
	From int64 `json:"from"`
}

type metricsAnswer struct {
	Res   string            `json:"res"`
	Items []json.RawMessage `json:"items"`
	// More: the answer does not reach the present; Next is the start (unix
	// seconds) the next question goes on from.
	More bool  `json:"more"`
	Next int64 `json:"next,omitempty"`
}

// sharedMetrics are the numbers of the monitoring as the group shares them, in buckets of
// 10 s, 1 min and 10 min. The Monitor has them.
type sharedMetrics interface {
	// SetSelf names this gateway among the nodes of its group.
	SetSelf(id, name string)
	// OpenNodes opens the history of the members, id to name, and removes that of
	// every other gateway.
	OpenNodes(members map[string]string)
	// Buckets returns the buckets this gateway counted itself, from a time on or
	// from the cursor of the page before. OwnGen moves with each of them.
	Buckets(resolution string, from time.Time, cursor string, limit int, now time.Time) (cm.MetricBucketPage, error)
	OwnGen() uint64
	// PutNodeBuckets stores those of another gateway and returns the start of the
	// newest one it took.
	PutNodeBuckets(id, name string, res cm.Resolution, items []cm.MetricBucket, now time.Time) (newest time.Time, err error)
}

// MetricsExchange makes the counters and charts those of the group (ADR-0010,
// contracts/cluster.md section 9a). Every gateway keeps the metric buckets of every other
// gateway, so each dashboard shows the sum of the group and any one node,
// also of a node that is gone. Pulled, like the events: every 10 s a
// gateway asks every member it reaches for the buckets after its cursor.
// Nothing here is in the request path, and nothing is decided by it.
//
// It outlives a reload with the numbers: a cursor is written down every ten minutes only.
type MetricsExchange struct {
	// dependencies
	numbers sharedMetrics
	log     *slog.Logger

	// state
	// seen is the hash of the newest buckets stored per member and ring, so
	// a bucket asked for again while it is fresh is written only when it
	// changed.
	mu   sync.Mutex
	seen map[string][sha256.Size]byte
	// cur is the cursor per member and ring, saved when it was last written
	// into the node's store (cursor, setCursor).
	cur   map[string]int64
	saved map[string]time.Time
	// answers keeps what this node answered while its own store stands
	// (keptAnswer); answersGen is the Monitor.OwnGen they belong to.
	amu        sync.Mutex
	answers    map[metricsQuestion]metricsKept
	answersGen uint64
}

func NewMetricsExchange(numbers sharedMetrics, log *slog.Logger) *MetricsExchange {
	return &MetricsExchange{numbers: numbers, log: log, seen: map[string][sha256.Size]byte{}, cur: map[string]int64{}, saved: map[string]time.Time{}}
}

func (g *MetricsExchange) GroupExchange() cluster.GroupExchange {
	return cluster.GroupExchange{
		Name: "cluster-metrics",
		Begin: func(_ context.Context, others cluster.OtherGateways) {
			g.numbers.SetSelf(others.ID(), others.Name())
			g.openNodes(others)
		},
		Answers: map[string]func(context.Context, string, []byte) ([]byte, error){
			askMetrics: g.answer,
		},
		Every: metricsEvery,
		Round: g.round,
	}
}

type metricsKept struct {
	raw []byte
	at  time.Time
}

const (
	// metricsCursorSaved is how often a cursor is written into the node's
	// store. In between it lives in memory: a cursor moves every ten
	// seconds per member, and each write into the store wakes every sync
	// call of the node that waits. After a restart a node asks again for
	// at most this much, and stores what it already holds a second time
	// over itself.
	metricsCursorSaved = 10 * time.Minute
	// metricsAnswerKept bounds how long an answer is kept although the own
	// store did not change, and metricsAnswersKept how many.
	metricsAnswerKept  = 30 * time.Second
	metricsAnswersKept = 64
)

// cursor is the start of the newest bucket stored of a member's ring.
func (g *MetricsExchange) cursor(others cluster.OtherGateways, key string) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v, ok := g.cur[key]; ok {
		return v
	}
	v, _ := strconv.ParseInt(others.Mark(key), 10, 64)
	g.cur[key] = v
	if v > 0 {
		// What the store holds counts as saved now; a cursor the store
		// does not hold yet is saved with its first step.
		g.saved[key] = time.Now()
	}
	return v
}

func (g *MetricsExchange) setCursor(others cluster.OtherGateways, key string, v int64, now time.Time) {
	g.mu.Lock()
	g.cur[key] = v
	save := now.Sub(g.saved[key]) >= metricsCursorSaved
	if save {
		g.saved[key] = now
	}
	g.mu.Unlock()
	if save {
		_ = others.SetMark(key, strconv.FormatInt(v, 10))
	}
}

// keptAnswer keeps what this node answers to a question while its own buckets
// stand: every member asks the same question within the same ten seconds,
// and each answer used to read the store.
func (g *MetricsExchange) keptAnswer(q metricsQuestion, now time.Time, make func() ([]byte, error)) ([]byte, error) {
	gen := g.numbers.OwnGen()
	g.amu.Lock()
	if g.answersGen != gen || g.answers == nil {
		g.answers, g.answersGen = map[metricsQuestion]metricsKept{}, gen
	}
	if k, ok := g.answers[q]; ok && now.Sub(k.at) < metricsAnswerKept && !now.Before(k.at) {
		g.amu.Unlock()
		return k.raw, nil
	}
	g.amu.Unlock()
	raw, err := make()
	if err != nil {
		return nil, err
	}
	g.amu.Lock()
	// Kept under the number read before the store was read: a bucket
	// written in between moves it and the answer is dropped.
	if g.answersGen == gen && len(g.answers) < metricsAnswersKept {
		g.answers[q] = metricsKept{raw: raw, at: now}
	}
	g.amu.Unlock()
	return raw, nil
}

// answer hands out this node's own buckets.
func (g *MetricsExchange) answer(_ context.Context, _ string, question []byte) ([]byte, error) {
	var q metricsQuestion
	if err := json.Unmarshal(question, &q); err != nil {
		return nil, err
	}
	return g.keptAnswer(q, time.Now(), func() ([]byte, error) { return g.readBuckets(q) })
}

// readBuckets reads this node's own buckets for a member's question.
func (g *MetricsExchange) readBuckets(q metricsQuestion) ([]byte, error) {
	var from time.Time
	if q.From > 0 {
		from = time.Unix(q.From, 0)
	}
	// Only what this node measured itself: Buckets reads its own store.
	// A ring is mostly empty on a node that started lately, so the
	// answer walks on until it holds buckets or reaches the present.
	ans := metricsAnswer{Res: q.Res, Items: []json.RawMessage{}}
	now := time.Now()
	cursor, size := "", 0
	for walk := 0; walk < metricsWalk; walk++ {
		page, err := g.numbers.Buckets(q.Res, from, cursor, 500, now)
		if err != nil {
			return nil, err
		}
		for i := range page.Items {
			raw, merr := json.Marshal(&page.Items[i])
			if merr != nil {
				return nil, merr
			}
			if len(ans.Items) == metricsPage || (size+len(raw) > metricsAnswerBytes && len(ans.Items) > 0) {
				// Cut: the next question starts at this bucket.
				if t, perr := time.Parse(time.RFC3339, page.Items[i].T); perr == nil {
					ans.More, ans.Next = true, t.Unix()
				}
				return json.Marshal(ans)
			}
			size += len(raw)
			ans.Items = append(ans.Items, raw)
		}
		if page.NextCursor == nil {
			return json.Marshal(ans)
		}
		cursor = *page.NextCursor
	}
	// Not at the present yet: the asker goes on from the cursor.
	if raw, derr := base64.RawURLEncoding.DecodeString(cursor); derr == nil {
		if n, perr := strconv.ParseInt(string(raw), 10, 64); perr == nil {
			ans.More, ans.Next = true, n
		}
	}
	return json.Marshal(ans)
}

// round asks every member this node reaches for its new buckets.
func (g *MetricsExchange) round(ctx context.Context, others cluster.OtherGateways) {
	if others.Removed() {
		return
	}
	g.openNodes(others)
	for _, peer := range others.Reachable() {
		for _, res := range []cm.Resolution{cm.Res10s, cm.Res1m, cm.Res10m} {
			g.pull(ctx, others, peer, res)
		}
	}
}

// openNodes opens the history of every gateway of the group and drops the
// history of members that were removed.
func (g *MetricsExchange) openNodes(others cluster.OtherGateways) {
	all, err := others.Members()
	if err != nil {
		return // keep what is open: a failed read is no removal
	}
	members := map[string]string{}
	for _, m := range all {
		if m.Gateway && !m.Removed && !m.Self {
			members[m.ID] = m.Name
		}
	}
	g.numbers.OpenNodes(members)
}

func stepOf(res cm.Resolution) time.Duration {
	switch res {
	case cm.Res10s:
		return 10 * time.Second
	case cm.Res1m:
		return time.Minute
	}
	return 10 * time.Minute
}

// pull asks one member for the buckets of one ring after this node's
// cursor and stores them. The cursor is the start of the newest bucket
// stored; buckets that ended within metricsFresh are asked for again.
func (g *MetricsExchange) pull(ctx context.Context, others cluster.OtherGateways, peer string, res cm.Resolution) {
	key := "metrics:" + string(res) + ":" + peer
	step := stepOf(res)
	for round := 0; round < metricsRounds && ctx.Err() == nil; round++ {
		now := time.Now()
		cur := g.cursor(others, key)
		var from int64
		if cur > 0 {
			from = cur + int64(step/time.Second)
			if fresh := now.Add(-metricsFresh).Truncate(step).Add(-step).Unix(); fresh < from {
				from = fresh
			}
		}
		q, _ := json.Marshal(metricsQuestion{Res: string(res), From: from})
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		raw, err := others.Ask(actx, peer, askMetrics, q)
		cancel()
		if err != nil {
			return
		}
		var ans metricsAnswer
		if json.Unmarshal(raw, &ans) != nil || ans.Res != string(res) || len(ans.Items) > metricsPage {
			return
		}
		items := make([]cm.MetricBucket, 0, len(ans.Items))
		var newest int64
		for _, it := range ans.Items {
			if len(it) > metricsBucketBytes {
				continue
			}
			var b cm.MetricBucket
			if json.Unmarshal(it, &b) != nil {
				continue
			}
			t, perr := time.Parse(time.RFC3339, b.T)
			if perr != nil {
				continue
			}
			newest = max(newest, t.Unix())
			sum := sha256.Sum256(it)
			sk := key + ":" + b.T
			g.mu.Lock()
			same := g.seen[sk] == sum
			if !same {
				if len(g.seen) > 4096 {
					g.seen = map[string][sha256.Size]byte{}
				}
				g.seen[sk] = sum
			}
			g.mu.Unlock()
			if !same {
				items = append(items, b)
			}
		}
		if len(items) > 0 {
			if _, err := g.numbers.PutNodeBuckets(peer, others.PeerName(peer), res, items, now); err != nil {
				ratelog.Warn(g.log, "cluster: the metric buckets of another node could not be stored", "from", others.PeerName(peer), "err", err)
				return
			}
		}
		// The cursor only moves forward, and never past this node's clock: a
		// member whose clock runs ahead must not make this node skip what it
		// writes later. An answer that was cut names where it goes on.
		next := newest
		if ans.More && ans.Next > 0 {
			next = max(next, ans.Next-int64(step/time.Second))
		}
		if limit := now.Add(2 * time.Minute).Unix(); next > cur && next <= limit {
			g.setCursor(others, key, next, now)
		} else if ans.More {
			return // no progress: ask again in the next round
		}
		if !ans.More {
			return
		}
	}
}
