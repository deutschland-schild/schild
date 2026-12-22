package impl

import (
	"net/netip"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// flushWrites writes the queued buckets synchronously (tests run without Start).
func (m *Monitor) flushWrites() {
	for {
		select {
		case j := <-m.writes:
			m.writeBucket(j)
		default:
			return
		}
	}
}

// distinctRegisters reports whether the client keys of ips fall into
// different registers of the HyperLogLog sketches. The hash seed is random
// per process, so two of a handful of clients share a register now and then;
// the sketch then counts one client less, by design.
func (m *Monitor) distinctRegisters(ips ...string) bool {
	used := map[uint64]bool{}
	for _, ip := range ips {
		h, _ := m.recorder.clientHash(netip.MustParseAddr(ip))
		i := h >> (64 - hllP)
		if used[i] {
			return false
		}
		used[i] = true
	}
	return true
}

// The queries of the history for every node, as the tests of a single gateway
// ask them.

// Series answers queryMetricSeries for every node.
func (m *Monitor) Series(q monitoring.SeriesQuery, now time.Time) (cm.SeriesResult, error) {
	return m.group().Series(q, now)
}

// Breakdown answers getTrafficBreakdown for every node.
func (m *Monitor) Breakdown(by string, from, to time.Time, site string, filters []string, top int, now time.Time) (monitoring.TrafficBreakdown, error) {
	return m.group().Breakdown(by, from, to, site, filters, top, now)
}

// Totals sums the traffic counters of [from, to) for every node.
func (m *Monitor) Totals(site string, from, to, now time.Time) (*cm.TrafficCounters, error) {
	return m.group().totals(site, from, to, now)
}

// TotalsCovered is Totals with what the rings covered, for every node.
func (m *Monitor) TotalsCovered(site string, from, to, now time.Time) (*cm.TrafficCounters, monitoring.Coverage, error) {
	return m.group().TotalsCovered(site, from, to, now)
}

// Kpis answers getWebsiteKpis for every node.
func (m *Monitor) Kpis(site string, from, to time.Time, filters []string, now time.Time) (websites.KpiSet, error) {
	return m.group().Kpis(site, from, to, filters, now)
}

// KpisSource names where Kpis reads from, for every node.
func (m *Monitor) KpisSource(filters []string, from, to, now time.Time) string {
	return m.group().KpisSource(filters, from, to, now)
}

// Realtime answers getWebsiteRealtime for every node.
func (m *Monitor) Realtime(site string, now time.Time) (websites.Realtime, error) {
	return m.group().Realtime(site, now)
}

// Strip returns the site-wide strip of [from, to] for every node.
func (m *Monitor) Strip(site string, from, to time.Time) []cr.StripPoint {
	return m.group().Strip(site, from, to)
}

// ClassifyBot classifies a request the way record does, without counting it.
func (m *Monitor) ClassifyBot(ua string, client netip.Addr) botClassification {
	known := m.recorder.userAgents.Load()
	u := known.classify(ua)
	return botClassification{ID: u.ID, Category: uint8(u.Bot), Verification: known.bots.Verify(u.ID, client)}
}
