package admission

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// Limits on request bodies (ADR-0003, contracts/body-limits.md). They protect the
// ingress, so they act in every mode. Reading a body costs a goroutine, a
// connection, memory and disk without taking an evaluation slot, so what runs
// at once is bounded here: per client, per network and for the whole gateway.

// goneWait: on HTTP/2 the error of a reset stream reaches the body just
// before the request context ends.
const goneWait = 50 * time.Millisecond

// rateMeter measures a body in fixed windows from its start, the online form
// of bodylimit.Rate. Times are milliseconds after the start. Enforcing nothing
// (E2), it only reports: each complete window gives one sample, and the first
// window under the minimum counts the body once.
type rateMeter struct {
	mu     sync.Mutex
	window int64 // the window bytes are added to
	bytes  int64
	below  bool
	closed bool
	sample func(rate int64, firstBelow bool)
}

// roll closes every window that ended by ms. A stall closes windows of 0.
func (m *rateMeter) roll(ms int64) {
	windowMS := int64(bodylimit.RateWindowS) * 1000
	for m.window < ms/windowMS {
		rate := m.bytes / bodylimit.RateWindowS
		first := rate < bodylimit.RateMinBytesPerS && !m.below
		m.below = m.below || first
		m.bytes = 0
		m.window++
		if m.sample != nil {
			m.sample(rate, first)
		}
	}
}

// add records n bytes read at ms.
func (m *rateMeter) add(ms, n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(ms)
	m.bytes += n
}

// tick closes the windows that ended by ms, for a body that sends nothing. It
// reports whether the body is still open.
func (m *rateMeter) tick(ms int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	m.roll(ms)
	return true
}

// close ends the measurement at ms. The open window gives no sample.
func (m *rateMeter) close(ms int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(ms)
	m.closed = true
}

// BodyGuard is the reader between a request body and whoever inspects it. It
// counts held bytes and the receive rate, and remembers why reading stopped.
// Its clock runs from the first Read to Finish, which the end of the body, an
// error or Close bring: the rules also run in between, before and after. Read,
// Close and Finish run on the goroutine of the request; Release may run on
// another one, after reading ended.
type BodyGuard struct {
	admission *Admission
	metrics   *metrics.Metrics // nil: nobody counts
	rc        io.ReadCloser
	class     string
	max       int64
	admitted  *AdmittedBody
	held      atomic.Int64
	busy      bool
	readErr   error

	begun, finished bool
	start           time.Time
	meter           *rateMeter // of a measured body, from the first Read on
	timer           *time.Timer
}

// NewBodyGuard guards the body of r. admitted is its place, nil for a request that is checked
// again: its body was read and measured before.
func (l *Admission) NewBodyGuard(r *http.Request, admitted *AdmittedBody, limits bodylimit.Limits, m *metrics.Metrics) *BodyGuard {
	return &BodyGuard{admission: l, metrics: m, rc: r.Body, class: hard_limits.BodyClass(r), max: limits.MaxInFlightBytes, admitted: admitted}
}

func (b *BodyGuard) begin() {
	if b.begun {
		return
	}
	b.begun, b.start = true, time.Now()
	if b.admitted != nil {
		b.meter = &rateMeter{sample: b.recordWindow}
		b.arm()
	}
}

// recordWindow records one complete window of a body.
func (b *BodyGuard) recordWindow(rate int64, firstBelow bool) {
	if b.metrics == nil {
		return
	}
	b.metrics.BodyRate.Observe(float64(rate))
	if firstBelow {
		b.metrics.BodiesBelowMinRate.Inc()
	}
}

// arm wakes the meter at the end of the running window, so a body that never
// sends another byte still shows up.
func (b *BodyGuard) arm() {
	windowMS := int64(bodylimit.RateWindowS) * 1000
	elapsed := time.Since(b.start).Milliseconds()
	next := time.Duration(windowMS-elapsed%windowMS) * time.Millisecond
	b.timer = time.AfterFunc(next, func() {
		if b.meter.tick(time.Since(b.start).Milliseconds()) {
			b.timer.Reset(time.Duration(windowMS) * time.Millisecond)
		}
	})
}

func (b *BodyGuard) Read(p []byte) (int, error) {
	b.begin()
	n, err := b.rc.Read(p)
	if n > 0 {
		if b.meter != nil {
			b.meter.add(time.Since(b.start).Milliseconds(), int64(n))
		}
		if b.hold(bodylimit.Held(b.class, int64(n))) > b.max {
			// Over max_in_flight_bytes: this body ends with the answer of a
			// full gateway, and its bytes go when its transaction closes.
			b.busy = true
			b.Finish()
			return n, hard_limits.ErrBodyBusy
		}
	}
	if err != nil && err != io.EOF {
		b.readErr = err
	}
	if err != nil {
		b.Finish()
	}
	return n, err
}

// Close ends the read. The body itself stays open: the server closes it, and what a refused
// client still sends is drained.
func (b *BodyGuard) Close() error {
	b.Finish()
	return nil
}

// hold adds to the held bytes and returns those of the gateway.
func (b *BodyGuard) hold(n int64) int64 {
	b.held.Add(n)
	if m := b.metrics; m != nil {
		m.BodyBytesInFlight.Add(float64(n))
	}
	return b.admission.held.Add(n)
}

// Finish ends the read: the place of the body, the histogram and the end of the
// measurement. A nil guard (no body) has nothing to end.
func (b *BodyGuard) Finish() {
	if b == nil || b.finished {
		return
	}
	b.finished = true
	b.admitted.End()
	if b.meter == nil {
		return
	}
	b.timer.Stop()
	elapsed := time.Since(b.start)
	b.meter.close(elapsed.Milliseconds())
	if m := b.metrics; m != nil {
		m.BodyReadSeconds.Observe(elapsed.Seconds())
	}
}

// Settle sets the held bytes to the n bytes of a body that left its transaction:
// the second copy of a multipart body is gone. A nil guard has nothing held.
func (b *BodyGuard) Settle(n int64) {
	if b == nil {
		return
	}
	d := n - b.held.Swap(n)
	b.admission.held.Add(d)
	if m := b.metrics; m != nil {
		m.BodyBytesInFlight.Add(float64(d))
	}
}

// Release gives back the held bytes. It runs when the temp files are gone: the
// body's own at the end of the request, or the transaction's when it never got
// that far. A nil guard (no body) has nothing to give.
func (b *BodyGuard) Release() {
	if b == nil {
		return
	}
	n := b.held.Swap(0)
	b.admission.held.Add(-n)
	if m := b.metrics; m != nil {
		m.BodyBytesInFlight.Add(-float64(n))
	}
}

// Verdict maps the error of reading the body to its limit.
func (b *BodyGuard) Verdict(r *http.Request, err error) *hard_limits.LimitError {
	if b != nil && b.busy {
		return hard_limits.ErrBodyBusy
	}
	if l, ok := hard_limits.IsLimit(err); ok && l != hard_limits.ErrBodyRead {
		return l
	}
	if b != nil && b.readErr != nil && bodylimit.ReadEndCode(readEnd(r, b.readErr)) == bodylimit.CodeClientGone {
		return hard_limits.ErrClientGone
	}
	return hard_limits.ErrBodyRead
}

// readEnd says how reading a body failed. A read timeout of the server
// (read_body, read_body_idle) leaves the client there, but says nothing against
// it: a tunnel or a radio gap looks the same (E10, ADR-0003).
func readEnd(r *http.Request, err error) string {
	var timeout net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return bodylimit.ReadEndTimeout
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return bodylimit.ReadEndClientLeft
	}
	t := time.NewTimer(goneWait)
	defer t.Stop()
	select {
	case <-r.Context().Done():
		return bodylimit.ReadEndClientLeft
	case <-t.C:
		return bodylimit.ReadEndError
	}
}
