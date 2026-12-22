package reqring

import (
	"math"
	"strings"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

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
	AlertFirst           map[string]int64            // rule -> first alert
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

// PageKey joins site and path.
func PageKey(site, path string) string { return site + "\x00" + path }

// SplitPageKey splits a PageKey.
func SplitPageKey(k string) (site, path string) {
	site, path, _ = strings.Cut(k, "\x00")
	return
}

// P95 of a page (upper bucket bound).
func (p *PageStats) P95() (float64, bool) { return LatencyQuantile(&p.Hist, 0.95) }

// LatencyQuantile is the upper bound in milliseconds of the bucket the quantile
// q lies in, and false without a request.
func LatencyQuantile(h *[cm.HistogramBuckets]float64, q float64) (float64, bool) {
	var total float64
	for _, n := range h {
		total += n
	}
	if total == 0 {
		return 0, false
	}
	target := math.Ceil(q * total)
	var cum float64
	for i, n := range h {
		cum += n
		if cum >= target {
			return LatencyMS(uint8(i)), true
		}
	}
	return LatencyMS(cm.HistogramBuckets - 2), true
}

// LatencyMS is the upper bound of a latency bucket (the overflow bucket
// reports the last finite bound).
func LatencyMS(b uint8) float64 {
	i := int(b)
	if i >= cm.HistogramBuckets-1 {
		i = cm.HistogramBuckets - 2
	}
	return cm.BucketBound(i)
}
