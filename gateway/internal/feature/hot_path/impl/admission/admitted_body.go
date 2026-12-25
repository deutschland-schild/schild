package admission

import (
	"net/netip"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// AdmittedBody is one counted body. End is safe to call more than once.
type AdmittedBody struct {
	l               *Admission
	client, network string
	large           bool
	m               *metrics.Metrics
	ended           atomic.Bool
}

// networkKey is the IPv4 /24 or the IPv6 /48 of an address.
func networkKey(ip netip.Addr) string {
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p.String()
}

// AdmitBody decides on one body and counts it when it is admitted.
func (l *Admission) AdmitBody(lim bodylimit.Limits, ip netip.Addr, netClass netclass.Class, declared int64, draw uint32, m *metrics.Metrics) (*AdmittedBody, bodylimit.Decision) {
	known := ip.IsValid()
	client, network := "", ""
	if known {
		client, network = clientip.ClientKey(ip), networkKey(ip)
	}
	large := bodylimit.Large(declared)
	l.mu.Lock()
	defer l.mu.Unlock()
	st := bodylimit.State{Large: large, LargeInFlight: l.largeBodies, Client: l.clients[client], Network: l.networks[network], InFlight: l.inFlight, InFlightBytes: l.held.Load(),
		ClientWaitingBytes: l.waitClients[client], NetWaitingBytes: l.waitNetworks[network], WaitingBytes: l.waiting, Pressure: int(l.pressure.Load())}
	d := bodylimit.Admit(lim, st, netClass, known, draw)
	if !d.Admitted {
		return nil, d
	}
	if l.clients == nil {
		l.clients, l.networks = map[string]int{}, map[string]int{}
	}
	if known {
		l.clients[client]++
		l.networks[network]++
	}
	l.inFlight++
	if large {
		l.largeBodies++
	}
	if m != nil {
		m.BodiesInFlight.Inc()
	}
	return &AdmittedBody{l: l, client: client, network: network, large: large, m: m}, d
}

// End gives the place back: the body was read, failed, or was never read.
func (a *AdmittedBody) End() {
	if a == nil || !a.ended.CompareAndSwap(false, true) {
		return
	}
	l := a.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.client != "" {
		if l.clients[a.client]--; l.clients[a.client] <= 0 {
			delete(l.clients, a.client)
		}
		if l.networks[a.network]--; l.networks[a.network] <= 0 {
			delete(l.networks, a.network)
		}
	}
	l.inFlight--
	if a.large {
		l.largeBodies--
	}
	if a.m != nil {
		a.m.BodiesInFlight.Dec()
	}
}
