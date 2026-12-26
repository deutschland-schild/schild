// Package monitoringtest is what the tests of others need of the monitoring (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package monitoringtest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/impl/request_ring"
)

// Monitor counts the requests and samples the server, and outlives a reload.
type Monitor = impl.Monitor

// MonitorConfig is what a Monitor works by.
type MonitorConfig = impl.MonitorConfig

// NewMonitor opens metrics.db; Start runs it.
func NewMonitor(settings MonitorConfig, now time.Time) (*Monitor, error) {
	return impl.NewMonitor(settings, now)
}

// RequestRing keeps single requests in files, and outlives a reload.
type RequestRing = request_ring.RequestRing

// RequestRingConfig is what a RequestRing works by.
type RequestRingConfig = request_ring.RequestRingConfig

// NewRequestRing opens the directory of the ring.
func NewRequestRing(settings RequestRingConfig) (*RequestRing, error) {
	return request_ring.NewRequestRing(settings)
}

// RequestExchange hands the requests of the ring to the group.
type RequestExchange = impl.RequestExchange

// NewRequestExchange hands on what ring has. keep is how long a request may be stored, 0 for ever.
func NewRequestExchange(ring monitoring.SharedRequestRing, keep func() time.Duration) *RequestExchange {
	return impl.NewRequestExchange(ring, keep)
}

// ReceivedRequests are the requests of one answer of another node.
type ReceivedRequests = impl.ReceivedRequests
