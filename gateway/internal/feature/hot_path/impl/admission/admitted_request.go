package admission

import (
	"net/netip"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// Requests waiting for the backend (ADR-0003, contracts/body-limits.md section 2a).
// A running request costs about 100 KiB whether it has a body or not: four
// goroutines and the buffers of two connections. Every request counts from its
// admission until it ended, in every mode, also one the allowlist lets past the
// WAF: the limit protects the memory of the ingress, not a website. A WebSocket
// or an event stream counts for as long as it runs, because it costs the same.

// AdmittedRequest is one counted request. End is safe to call more than once.
type AdmittedRequest struct {
	l               *Admission
	client, network string
	m               *metrics.Metrics
	ended           atomic.Bool
}

// AdmitRequest decides on one request and counts it when it is admitted.
func (l *Admission) AdmitRequest(lim bodylimit.RequestLimits, ip netip.Addr, netClass netclass.Class, draw uint32, m *metrics.Metrics) (*AdmittedRequest, bodylimit.Decision) {
	known := ip.IsValid()
	client, network := "", ""
	if known {
		client, network = clientip.ClientKey(ip), networkKey(ip)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := bodylimit.RequestState{Client: l.reqClients[client], Network: l.reqNetworks[network], Waiting: l.requests, Pressure: int(l.pressure.Load())}
	d := bodylimit.AdmitRequest(lim, st, netClass, known, draw)
	if !d.Admitted {
		return nil, d
	}
	if l.reqClients == nil {
		l.reqClients, l.reqNetworks = map[string]int{}, map[string]int{}
	}
	if known {
		l.reqClients[client]++
		l.reqNetworks[network]++
	}
	l.requests++
	if m != nil {
		m.RequestsWaiting.Inc()
	}
	return &AdmittedRequest{l: l, client: client, network: network, m: m}, d
}

// End gives the place back. A nil admission has none.
func (a *AdmittedRequest) End() {
	if a == nil || !a.ended.CompareAndSwap(false, true) {
		return
	}
	l := a.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.client != "" {
		if l.reqClients[a.client]--; l.reqClients[a.client] <= 0 {
			delete(l.reqClients, a.client)
		}
		if l.reqNetworks[a.network]--; l.reqNetworks[a.network] <= 0 {
			delete(l.reqNetworks, a.network)
		}
	}
	l.requests--
	if a.m != nil {
		a.m.RequestsWaiting.Dec()
	}
}
