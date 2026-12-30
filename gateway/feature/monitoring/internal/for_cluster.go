package internal

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/request_ring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// GroupExchanges bring the numbers of each gateway to the others.
func (m *MonitoringService) GroupExchanges() []cluster.GroupExchange {
	if m.state.metricsExchange == nil {
		return nil
	}
	return []cluster.GroupExchange{m.state.metricsExchange.GroupExchange()}
}

// SharedRequests bring the single requests of each gateway to the others.
func (m *MonitoringService) SharedRequests() cluster.SharedRequests {
	if m.state.ring == nil {
		return nil
	}
	return NewRequestExchange(m.state.ring, func() time.Duration {
		return time.Duration(min(duration_settings.In(m.state.settings.Requests.Keep, time.Hour), m.storage.Retention().RawIPDays*24)) * time.Hour
	})
}

// ForgetErasedClient deletes the single requests of client.
func (m *MonitoringService) ForgetErasedClient(ctx context.Context, client netip.Addr) error {
	if m.state.ring == nil {
		return nil
	}
	_, err := m.state.ring.ForgetIP(ctx, client)
	return err
}

// AddVitals writes the numbers of the last minute into v. They are of this gateway alone, and
// nothing of it is stored or decided on.
func (m *MonitoringService) AddVitals(v *cluster.GroupVitals, now time.Time) {
	if m.state.monitor == nil {
		return
	}
	n, err := m.state.monitor.Now("", now)
	if err != nil {
		return
	}
	v.RequestsPerS = n.Traffic.RequestsPerS
	v.StoppedShare, v.LatencyP95MS = n.Traffic.StoppedShare, n.Traffic.LatencyTotalP95MS
	if s := n.Server; s != nil {
		v.CPUUsage, v.MemoryUsedRatio = s.CPUUsage, s.MemoryUsedRatio
		if s.Disk != nil {
			r := s.Disk.UsedRatio
			v.DiskUsedRatio = &r
		}
	}
}

// Bounds of a request another node hands over: what a member sends is input
// from outside.
const (
	maxForeignHost = 255
	maxForeignPath = 2048
	maxForeignText = 1024
)

// RequestExchange translates between the request ring and what a group sends of it.
type RequestExchange struct {
	ring monitoring.SharedRequestRing
	keep func() time.Duration
}

// NewRequestExchange: keep is how long a request may be stored right now, 0 for ever.
func NewRequestExchange(ring monitoring.SharedRequestRing, keep func() time.Duration) *RequestExchange {
	return &RequestExchange{ring: ring, keep: keep}
}

func (x *RequestExchange) NumberRequests(max, maxBytes int) { x.ring.Tee(max, maxBytes) }

func (x *RequestExchange) NextNumber() uint64 { return x.ring.ServedNext() }

func (x *RequestExchange) NumbersEpoch() string { return x.ring.ServedEpoch() }

func (x *RequestExchange) RequestsAfter(number uint64, limit, maxBytes int, compact bool) (cluster.ServedRequests, error) {
	rows, first, next := x.ring.Served(number, limit, maxBytes)
	served := cluster.ServedRequests{Count: len(rows), First: first, Next: next}
	if compact {
		served.Rows = request_ring.AppendEntries(make([]byte, 0, 16+len(rows)*72), rows)
		return served, nil
	}
	if rows == nil {
		rows = []reqring.RequestEntry{}
	}
	var err error
	served.Rows, err = json.Marshal(rows)
	return served, err
}

func (x *RequestExchange) ReadRequests(raw []byte, compact bool, max int) (cluster.ReceivedRequests, error) {
	received := &ReceivedRequests{exchange: x}
	var err error
	switch {
	case compact:
		received.Rows, err = request_ring.ReadEntries(raw, max)
	case len(raw) > 0: // a JSON answer can lack the field
		err = json.Unmarshal(raw, &received.Rows)
	}
	if err != nil {
		return nil, err
	}
	received.Rows = received.Rows[:min(len(received.Rows), max)]
	return received, nil
}

func (x *RequestExchange) StorageBehind() bool {
	waiting, room := x.ring.Backlog()
	return waiting > room/2
}

// Takes reports whether this node stores a request a member served:
// its fields within their bounds, its time within what the ring keeps, and
// its address not erased since (an erased address must not come back with a
// request that was on its way).
func (x *RequestExchange) Takes(e *reqring.RequestEntry, erasedAt func(client netip.Addr) (at time.Time, erased bool), now time.Time) bool {
	if !e.Client.IsValid() || len(e.Host) > maxForeignHost || len(e.RawPath) > maxForeignPath || len(e.Template) > maxForeignPath ||
		len(e.Site) > maxForeignHost || len(e.Referrer) > maxForeignText || len(e.UA) > maxForeignText || len(e.EventID) > 64 {
		return false
	}
	for i := range e.Rules {
		if len(e.Rules[i]) > 64 {
			return false
		}
	}
	t := time.UnixMilli(e.T)
	keep := x.keep()
	if t.After(now.Add(time.Minute)) || (keep > 0 && now.Sub(t) > keep) {
		return false
	}
	// A minute of margin: the clocks of two nodes differ.
	if at, ok := erasedAt(e.Client); ok && !t.After(at.Add(time.Minute)) {
		return false
	}
	return true
}

// ReceivedRequests are the requests of one answer.
type ReceivedRequests struct {
	exchange *RequestExchange
	Rows     []reqring.RequestEntry
}

func (r *ReceivedRequests) Len() int { return len(r.Rows) }

// Store filters the rows in place: they are no longer needed whole after this.
func (r *ReceivedRequests) Store(ctx context.Context, after, next uint64, erasedAt func(client netip.Addr) (at time.Time, erased bool)) (stored int, cursor uint64, complete bool) {
	now := time.Now()
	take := r.Rows[:0]
	for i := range r.Rows {
		if r.exchange.Takes(&r.Rows[i], erasedAt, now) {
			take = append(take, r.Rows[i])
		}
	}
	stored = r.exchange.ring.AddForeignWait(ctx, take)
	if stored < len(take) {
		return stored, resumeAt(after, next, take, stored), false
	}
	return stored, next, true
}

// resumeAt is the cursor for the answer that the writer did not take whole:
// it goes on after the last request that was handed over. Without numbers (a
// member of an earlier draft) the rest of the answer is lost, as it always
// was.
func resumeAt(after, ansNext uint64, take []reqring.RequestEntry, placed int) uint64 {
	if placed > 0 && take[placed-1].Seq > after {
		return take[placed-1].Seq
	}
	if take[placed].Seq > 0 {
		return after
	}
	return ansNext
}

var (
	_ cluster.SharedRequests   = (*RequestExchange)(nil)
	_ cluster.ReceivedRequests = (*ReceivedRequests)(nil)
)
