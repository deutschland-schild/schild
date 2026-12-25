package request_ring

import (
	"context"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

const maxAlertSets = 16

// Bounds of an alert scan.
const (
	maxAlertVisitors = 100_000
	maxPages         = 20_000
)

// Alerts scans the range twice: the first pass counts pages and rules and
// finds the visitors with alerts, the second summarises those visitors.
func (r *RequestRing) Alerts(ctx context.Context, site string, from, to time.Time) (*reqring.AlertStats, error) {
	if err := r.lockForQuery(ctx); err != nil {
		return nil, err
	}
	defer r.unlockAfterQuery()
	k := newDimensionKeys()
	st := &reqring.AlertStats{Pages: map[string]*reqring.PageStats{}, Rules: map[string]*reqring.RuleStats{}, Visitors: map[[8]byte]*reqring.VisitorStats{}}
	f, t := from.UnixMilli(), to.UnixMilli()
	info, err := r.scanRecords(ctx, f, t, func(x *ringRecord, w float64) {
		if site != "" && x.Site != site {
			return
		}
		addAlertRecord(st, k, x, w)
	})
	if err != nil {
		return nil, err
	}
	if len(st.Visitors) > 0 {
		if _, err := r.scanRecords(ctx, f, t, func(x *ringRecord, _ float64) {
			if site != "" && x.Site != site {
				return
			}
			if v := st.Visitors[x.Visitor]; v != nil {
				addVisitorRecord(v, x)
			}
		}); err != nil {
			return nil, err
		}
	}
	st.Exact = info.exact()
	st.From = max(f, info.covered)
	return st, nil
}

// addAlertRecord counts one record of the first alert pass in its page entry,
// its rule entries and the visitor set.
func addAlertRecord(st *reqring.AlertStats, k *dimensionKeys, x *ringRecord, w float64) {
	key := reqring.PageKey(x.Site, k.path(x))
	p := st.Pages[key]
	if p == nil {
		if len(st.Pages) >= maxPages {
			return
		}
		p = newPageStats(x.Site)
		st.Pages[key] = p
	}
	p.Requests += w
	p.Status[min(max(int(x.Status/100)-1, 0), 4)] += w
	p.Hist[min(int(x.Dur), cm.HistogramBuckets-1)] += w
	if !x.isWAFAlert() {
		return
	}
	p.Detections += w
	if x.Outcome == reqring.OutcomeBlockedWAF {
		p.Blocked += w
	} else {
		p.WouldBlock += w
		if x.Status/100 == 2 {
			p.ObserveFollowedBy2xx += w
		}
	}
	if p.FirstAlert == 0 || x.T < p.FirstAlert {
		p.FirstAlert = x.T
	}
	if _, ok := st.Visitors[x.Visitor]; !ok && len(st.Visitors) < maxAlertVisitors {
		st.Visitors[x.Visitor] = &reqring.VisitorStats{W: w}
	}
	for i := uint8(0); i < x.NRules; i++ {
		addRuleHit(st, p, key, x.Rules[i], x, w)
	}
}

// newPageStats starts the entries of a page: per rule counters, visitors and
// sample events.
func newPageStats(site string) *reqring.PageStats {
	return &reqring.PageStats{Site: site, Rules: map[string]float64{}, AlertVisitors: map[string]map[[8]byte]bool{}, SampleEvents: map[string][][16]byte{},
		AlertFirst: map[string]int64{}}
}

// addRuleHit counts an alert record of rule id in the page entry of key and
// the rule entry of id.
func addRuleHit(st *reqring.AlertStats, p *reqring.PageStats, key, id string, x *ringRecord, w float64) {
	p.Rules[id] += w
	if f, ok := p.AlertFirst[id]; !ok || x.T < f {
		p.AlertFirst[id] = x.T
	}
	av := p.AlertVisitors[id]
	if av == nil {
		av = map[[8]byte]bool{}
		p.AlertVisitors[id] = av
	}
	if len(av) < maxAlertVisitors {
		av[x.Visitor] = true
	}
	if x.HasEvent && len(p.SampleEvents[id]) < 5 {
		p.SampleEvents[id] = append(p.SampleEvents[id], x.EventID)
	}
	rs := st.Rules[id]
	if rs == nil {
		rs = &reqring.RuleStats{Pages: map[string]float64{}, Visitors: map[[8]byte]bool{}}
		st.Rules[id] = rs
	}
	rs.Detections += w
	if x.Outcome == reqring.OutcomeBlockedWAF {
		rs.Blocked += w
	} else {
		rs.WouldBlock += w
	}
	rs.Pages[key] += w
	if len(rs.Visitors) < maxAlertVisitors {
		rs.Visitors[x.Visitor] = true
	}
}

// addVisitorRecord counts one record of the second alert pass in the stats of the
// visitor with alerts (the caller found that visitor).
func addVisitorRecord(v *reqring.VisitorStats, x *ringRecord) {
	v.Requests++
	if x.PageView {
		v.PageViews++
	}
	if x.Status/100 == 2 {
		v.S2xx++
	}
	if x.isForwardedBrowser() || int(x.BotCat) == len(cm.BotCategories)-1 && !x.HasBot {
		v.Browser = true
	}
	if x.isWAFAlert() {
		v.Alerts++
		if len(v.AlertRules) < maxAlertSets {
			var set [3]string
			copy(set[:], x.Rules[:x.NRules])
			v.AlertRules = append(v.AlertRules, set)
		} else {
			v.Many = true
		}
	}
}

// botCounts of one catalogue bot.
type botCounts struct {
	Requests, BytesOut float64
	LastSeen           int64
	Verif              [5]float64 // by RequestEntry.Verif
	Disallowed         float64
	Blocked            float64 // FEAT-07: blocked_crawler
	WouldBlock         float64 // FEAT-07: would_block of the crawler policy alone
	RobotsRead         int64   // last request to /robots.txt (ms; 0 none)
	Category           uint8
}

// botScan is the result of a bot scan.
type botScan struct {
	Bots       map[uint16]*botCounts
	Categories map[uint8]*[3]float64 // requests, bytes, distinct bots
	MinRate    float64
}

// scanBots scans the range for the bot overview.
func (r *RequestRing) scanBots(ctx context.Context, site string, from, to time.Time) (*botScan, error) {
	if err := r.lockForQuery(ctx); err != nil {
		return nil, err
	}
	defer r.unlockAfterQuery()
	out := &botScan{Bots: map[uint16]*botCounts{}, Categories: map[uint8]*[3]float64{}}
	seen := map[uint16]bool{}
	info, err := r.scanRecords(ctx, from.UnixMilli(), to.UnixMilli(), func(x *ringRecord, w float64) {
		if site != "" && x.Site != site {
			return
		}
		c := out.Categories[x.BotCat]
		if c == nil {
			c = &[3]float64{}
			out.Categories[x.BotCat] = c
		}
		c[0] += w
		c[1] += w * float64(x.BytesOut)
		if !x.HasBot {
			return
		}
		if !seen[x.Bot] {
			seen[x.Bot] = true
			c[2]++
		}
		b := out.Bots[x.Bot]
		if b == nil {
			b = &botCounts{Category: x.BotCat}
			out.Bots[x.Bot] = b
		}
		b.Requests += w
		b.BytesOut += w * float64(x.BytesOut)
		b.LastSeen = max(b.LastSeen, x.T)
		b.Verif[min(int(x.Verif), 4)] += w
		if x.Disallowed {
			b.Disallowed += w
		}
		switch {
		case x.Outcome == reqring.OutcomeBlockedCrawler:
			b.Blocked += w
		case x.Crawler:
			b.WouldBlock += w
		}
		if x.Path == "/robots.txt" && x.Status/100 == 2 {
			b.RobotsRead = max(b.RobotsRead, x.T)
		}
	})
	out.MinRate = info.minRate
	return out, err
}
