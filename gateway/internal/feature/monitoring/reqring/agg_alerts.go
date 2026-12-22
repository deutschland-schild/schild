package reqring

import (
	"context"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// ---------------------------------------------------------------- alerts

// VisitorStats summarise one visitor within the range of an alert scan.
type VisitorStats struct {
	Requests, Alerts, PageViews, S2xx int
	Browser                           bool
	// AlertRules are the rule sets of its alert requests (at most
	// maxAlertSets; Many: more alert requests than that).
	AlertRules [][3]string
	Many       bool
	W          float64 // sample weight
}

const maxAlertSets = 16

// NormalFor reports whether a visitor otherwise behaved like a normal
// visitor for rule: page views, 2xx answers, a browser, requests without an
// alert, and every alert request of it matched rule (no alert of another
// rule alone).
func (v *VisitorStats) NormalFor(rule string) bool {
	if v.PageViews == 0 || v.S2xx == 0 || !v.Browser || v.Alerts >= v.Requests || v.Many {
		return false
	}
	for _, set := range v.AlertRules {
		if set[0] != rule && set[1] != rule && set[2] != rule {
			return false
		}
	}
	return true
}

// PageStats of one page.
type PageStats struct {
	Site                 string
	Requests, Detections float64
	Blocked, WouldBlock  float64
	Status               [5]float64
	Hist                 [cm.HistogramBuckets]float64
	Rules                map[string]float64
	ObserveFollowedBy2xx float64
	FirstAlert           int64
	AlertVisitors        map[string]map[[8]byte]bool // rule -> visitors
	SampleEvents         map[string][][16]byte       // rule -> up to 5 event ids
	alertFirst           map[string]int64            // rule -> first alert
	_                    struct{}
}

// RuleStats of one rule.
type RuleStats struct {
	Detections, Blocked, WouldBlock float64
	Pages                           map[string]float64 // path -> detections
	Visitors                        map[[8]byte]bool
}

// AlertStats is the result of an alert scan.
type AlertStats struct {
	Pages    map[string]*PageStats // key site + "\x00" + path
	Rules    map[string]*RuleStats
	Visitors map[[8]byte]*VisitorStats
	Exact    bool
	From     int64 // coverage start within the range (ms)
}

// Bounds of an alert scan.
const (
	maxAlertVisitors = 100_000
	maxPages         = 20_000
)

// PageKey joins site and path.
func PageKey(site, path string) string { return site + "\x00" + path }

// SplitPageKey splits a PageKey.
func SplitPageKey(k string) (site, path string) {
	site, path, _ = strings.Cut(k, "\x00")
	return
}

// Alerts scans the range twice: the first pass counts pages and rules and
// finds the visitors with alerts, the second summarises those visitors.
func (r *Ring) Alerts(ctx context.Context, site string, from, to time.Time) (*AlertStats, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	defer r.unlock()
	k := newKeyer()
	st := &AlertStats{Pages: map[string]*PageStats{}, Rules: map[string]*RuleStats{}, Visitors: map[[8]byte]*VisitorStats{}}
	f, t := from.UnixMilli(), to.UnixMilli()
	info, err := r.aggScan(ctx, f, t, func(x *Rec, w float64) {
		if site != "" && x.Site != site {
			return
		}
		st.addAlertRecord(k, x, w)
	})
	if err != nil {
		return nil, err
	}
	if len(st.Visitors) > 0 {
		if _, err := r.aggScan(ctx, f, t, func(x *Rec, _ float64) {
			if site != "" && x.Site != site {
				return
			}
			if v := st.Visitors[x.Visitor]; v != nil {
				v.addRecord(x)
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
func (st *AlertStats) addAlertRecord(k *keyer, x *Rec, w float64) {
	key := PageKey(x.Site, k.path(x))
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
	if !alert(x) {
		return
	}
	p.Detections += w
	if x.Outcome == OutBlockedWAF {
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
		st.Visitors[x.Visitor] = &VisitorStats{W: w}
	}
	for i := uint8(0); i < x.NRules; i++ {
		st.addRuleHit(p, key, x.Rules[i], x, w)
	}
}

// newPageStats starts the entries of a page: per rule counters, visitors and
// sample events.
func newPageStats(site string) *PageStats {
	return &PageStats{Site: site, Rules: map[string]float64{}, AlertVisitors: map[string]map[[8]byte]bool{}, SampleEvents: map[string][][16]byte{},
		alertFirst: map[string]int64{}}
}

// addRuleHit counts an alert record of rule id in the page entry of key and
// the rule entry of id.
func (st *AlertStats) addRuleHit(p *PageStats, key, id string, x *Rec, w float64) {
	p.Rules[id] += w
	if f, ok := p.alertFirst[id]; !ok || x.T < f {
		p.alertFirst[id] = x.T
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
		rs = &RuleStats{Pages: map[string]float64{}, Visitors: map[[8]byte]bool{}}
		st.Rules[id] = rs
	}
	rs.Detections += w
	if x.Outcome == OutBlockedWAF {
		rs.Blocked += w
	} else {
		rs.WouldBlock += w
	}
	rs.Pages[key] += w
	if len(rs.Visitors) < maxAlertVisitors {
		rs.Visitors[x.Visitor] = true
	}
}

// addRecord counts one record of the second alert pass in the stats of the
// visitor with alerts (the caller found that visitor).
func (v *VisitorStats) addRecord(x *Rec) {
	v.Requests++
	if x.PageView {
		v.PageViews++
	}
	if x.Status/100 == 2 {
		v.S2xx++
	}
	if browserFwd(x) || int(x.BotCat) == len(cm.BotCategories)-1 && !x.HasBot {
		v.Browser = true
	}
	if alert(x) {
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

// FirstAlertOf returns the first alert time of rule on a page.
func (p *PageStats) FirstAlertOf(rule string) int64 { return p.alertFirst[rule] }

// P95 of a page (upper bucket bound).
func (p *PageStats) P95() (float64, bool) { return quantile(&p.Hist, 0.95) }

// ---------------------------------------------------------------- bots

// BotStats of one catalogue bot.
type BotStats struct {
	Requests, BytesOut float64
	LastSeen           int64
	Verif              [5]float64 // by Entry.Verif
	Disallowed         float64
	Blocked            float64 // FEAT-07: blocked_crawler
	WouldBlock         float64 // FEAT-07: would_block of the crawler policy alone
	RobotsRead         int64   // last request to /robots.txt (ms; 0 none)
	Category           uint8
}

// BotScan is the result of a bot scan.
type BotScan struct {
	Bots       map[uint16]*BotStats
	Categories map[uint8]*[3]float64 // requests, bytes, distinct bots
	MinRate    float64
}

// Bots scans the range for the bot overview.
func (r *Ring) Bots(ctx context.Context, site string, from, to time.Time) (*BotScan, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	defer r.unlock()
	out := &BotScan{Bots: map[uint16]*BotStats{}, Categories: map[uint8]*[3]float64{}}
	seen := map[uint16]bool{}
	info, err := r.aggScan(ctx, from.UnixMilli(), to.UnixMilli(), func(x *Rec, w float64) {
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
			b = &BotStats{Category: x.BotCat}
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
		case x.Outcome == OutBlockedCrawler:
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
