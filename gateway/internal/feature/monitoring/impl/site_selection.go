package impl

import (
	"strconv"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// siteSelection is a resolved site filter.
type siteSelection struct {
	id    string
	slot  int
	whole bool // the whole traffic of the gateway (no filter, or its only website)
	none  bool // a website without numbers here (unprotected, untracked)
}

// selectSite resolves the site parameter (FEAT-04): "" is the whole gateway; a
// website id of this gateway its slot; a gateway with one protected
// website answers it from the whole traffic. Unknown ids: ErrUnknownSite.
func (m *Monitor) selectSite(site string) (siteSelection, error) {
	if site == "" {
		return siteSelection{whole: true, slot: sites.NoSlot}, nil
	}
	v := m.view()
	if v == nil {
		if site == defaultSite {
			return siteSelection{id: site, whole: true, slot: sites.NoSlot}, nil
		}
		return siteSelection{}, monitoring.ErrUnknownSite
	}
	w, ok := v.Website(site)
	if !ok {
		return siteSelection{}, monitoring.ErrUnknownSite
	}
	sel := siteSelection{id: site, slot: v.SlotOf(site)}
	switch {
	case w.Protection == websites.Unprotected:
		sel.none = true
	case v.Protected == 1:
		sel.whole = true
	case sel.slot < 0 || sel.slot == v.OtherSlot():
		sel.none = true
	}
	return sel, nil
}

// checkSite reports whether site is empty or a website of this gateway.
func (m *Monitor) checkSite(site string) error {
	_, err := m.selectSite(site)
	return err
}

// siteBucket returns the part of b that belongs to the selected website:
// its counters, latency and estimates with the server values of b. nil
// for a website without numbers.
func siteBucket(b *cm.MetricBucket, sel siteSelection) *cm.MetricBucket {
	if sel.whole {
		return b
	}
	if sel.none {
		return nil
	}
	out := &cm.MetricBucket{T: b.T, Resolution: b.Resolution, StepS: b.StepS, Partial: b.Partial, GapKind: b.GapKind, Values: b.Values, Objects: b.Objects,
		Latency: cm.BucketLatency{Total: emptyHist(), Overhead: emptyHist(), Upstream: emptyHist()}}
	for i := range b.Sites {
		s := &b.Sites[i]
		if s.Site != sel.id {
			continue
		}
		out.Traffic = s.Traffic
		if s.Latency != nil {
			out.Latency = *s.Latency
		}
		if s.Clients != nil {
			out.Clients = *s.Clients
		}
		out.Top = s.Top
		break
	}
	return out
}

// siteToRead is the website a read needs (readParts.only): none for the whole
// gateway, else the selected one.
func siteToRead(sel siteSelection) string {
	if sel.whole || sel.none || sel.id == "" {
		return "-"
	}
	return sel.id
}

func emptyHist() cm.LatencyHistogram {
	return cm.LatencyHistogram{Scheme: cm.HistogramScheme, Counts: map[string]int64{}}
}

// ringOnly reports whether a filter needs the request ring whatever the
// number of filters (FEAT-11: ip, user_agent).
func ringOnly(fs []monitoring.Filter) bool {
	for _, f := range fs {
		for _, d := range cm.RingFilterDimensions {
			if f.Dim == d {
				return true
			}
		}
	}
	return false
}

// filterEntry returns the counts of the filter value in a bucket's top
// lists (zero when the value is not listed) and whether the dimension has a
// top list there.
func filterEntry(top *cm.BucketTop, t *cm.TrafficCounters, f monitoring.Filter) (cm.TopEntry, bool) {
	if f.Dim == "status_class" {
		s := t.Status
		n := map[string]int64{"1xx": s.S1xx, "2xx": s.S2xx, "3xx": s.S3xx, "4xx": s.S4xx, "5xx": s.S5xx}
		v, ok := n[f.Value]
		if !ok {
			return cm.TopEntry{}, true
		}
		return cm.TopEntry{Key: f.Value, Requests: v, Stopped: stoppedOfClass(t, f.Value)}, true
	}
	if top == nil {
		return cm.TopEntry{}, false
	}
	for _, e := range topList(top, f.Dim) {
		if e.Key == f.Value {
			return e, true
		}
	}
	return cm.TopEntry{}, true
}

// stoppedOfClass splits the stopped requests by the status class of
// schild's answer. Every stop (WAF and behaviour blocks 403, rate limits
// 429, request limits 400/413/431) answers a 4xx. fail_closed (503) is
// never counted in stopped (countRequest), so it neither adds to 5xx nor
// comes off 4xx (FEAT-04 fix round 2, re-measurement B 3.3 a: 342 fail_closed
// gave 4xx 211 and 5xx 342 for a truth of 511 and 0). The counters do not
// keep the status per stop, so the split stays marked as an estimate
// (statusStoppedExact).
func stoppedOfClass(t *cm.TrafficCounters, class string) int64 {
	if class == "4xx" {
		return t.Stopped
	}
	return 0
}

// statusStoppedExact: under a status_class filter, stopped is split by
// stoppedOfClass (an estimate) and would_block is not known (forwarded
// requests get the backend's status).
const statusStoppedExact = false

// filteredTraffic is the TrafficCounters of a bucket under one filter:
// requests, stopped, would_block and detections only.
func filteredTraffic(b *cm.MetricBucket, f monitoring.Filter) (cm.TrafficCounters, bool) {
	e, ok := filterEntry(b.Top, &b.Traffic, f)
	if !ok {
		return cm.TrafficCounters{}, false
	}
	det := e.Detections
	if f.Dim == "rule" {
		det = e.Requests
	}
	return cm.TrafficCounters{Requests: e.Requests, Stopped: e.Stopped, WouldBlock: e.WouldBlock, Detections: det}, true
}

// filterMetric reports whether a metric can be answered under a filter
// from the top lists.
func filterMetric(id string) bool {
	switch id {
	case "traffic.requests", "traffic.stopped", "traffic.would_block", "traffic.detections":
		return true
	}
	return false
}

func atoiKey(k string) int {
	i, _ := strconv.Atoi(k)
	return i
}
