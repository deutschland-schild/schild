package admission

import (
	"io"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
)

const (
	// drainWindow is the longest a refused request is read before its answer.
	drainWindow = 2 * time.Second
	// drainRepeat is how often the end of the window is applied again.
	drainRepeat = 50 * time.Millisecond
	// drainBytes is what is read of it, so that keep-alive connections survive
	// small refused uploads; larger ones are closed by the server.
	drainBytes = 64 << 10
)

// The refusals of what the gateway takes on at once (ADR-0003, contracts/body-limits.md), next to
// hard_limits.ErrBodyBusy. They act in every mode and write no incident.
var (
	// errBodyShare is a client over its share, ErrBodyShareBusy the same on a shared
	// address, which never gets a 429 (FEAT-05).
	errBodyShare     = &hard_limits.LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeClientShare}
	ErrBodyShareBusy = &hard_limits.LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeClientShare}
	// errBodyWaitShare: a client or network holds its share of memory in bodies
	// waiting for the backend, ErrBodyWaitShareBusy the same on a shared address.
	errBodyWaitShare     = &hard_limits.LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeWaitingShare}
	ErrBodyWaitShareBusy = &hard_limits.LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeWaitingShare}
	// errRequestShare: a client or network holds its share of the requests waiting for
	// the backend, ErrRequestShareBusy the same on a shared address, ErrRequestBusy the
	// whole gateway.
	errRequestShare     = &hard_limits.LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeRequestShare}
	ErrRequestShareBusy = &hard_limits.LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeRequestShare}
	ErrRequestBusy      = &hard_limits.LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeRequestBusy}
)

// RefusalOf is the limit of a refused admission.
func RefusalOf(status int, code string) *hard_limits.LimitError {
	limited := status == http.StatusTooManyRequests
	pick := func(share, shared *hard_limits.LimitError) *hard_limits.LimitError {
		if limited {
			return share
		}
		return shared
	}
	switch code {
	case bodylimit.CodeClientShare:
		return pick(errBodyShare, ErrBodyShareBusy)
	case bodylimit.CodeWaitingShare:
		return pick(errBodyWaitShare, ErrBodyWaitShareBusy)
	case bodylimit.CodeRequestShare:
		return pick(errRequestShare, ErrRequestShareBusy)
	case bodylimit.CodeRequestBusy:
		return ErrRequestBusy
	}
	return hard_limits.ErrBodyBusy
}

// AbortReason is why the body of a request refused by limit counts as aborted, "" when it does
// not.
func AbortReason(limit *hard_limits.LimitError) string {
	switch limit {
	case hard_limits.ErrBodyTooLarge, hard_limits.ErrRawTooLarge:
		return bodylimit.AbortTooLarge
	case errBodyShare, ErrBodyShareBusy:
		return bodylimit.AbortShare
	case errBodyWaitShare, ErrBodyWaitShareBusy:
		return bodylimit.AbortWaiting
	case hard_limits.ErrBodyBusy:
		return bodylimit.AbortBusy
	case hard_limits.ErrClientGone:
		return bodylimit.AbortClientGone
	}
	return ""
}

// Drain reads a little of an unread body before a refusal, for at most
// drainWindow. Without a read deadline nothing is read: a client must not be
// able to hold the answer open.
//
// A deadline set once is not enough: the body reader of Caddy (idle timeouts
// since 2.11.6) sets its own deadline on every read, which replaces this one.
// So a timer ends the read at the window, and repeats until the read returns,
// because a read that starts at that moment arms a new deadline.
func (l *Admission) Drain(w http.ResponseWriter, r *http.Request) (closeNow bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return false
	}
	// Under memory pressure the window is the problem: a flood of refused bodies
	// keeps thousands of sockets open and full for it (ADR-0003). No drain, and the
	// connection goes with the answer (CloseConnection), which is what closeNow says.
	if l.pressure.Load() >= bodylimit.PressureBodies {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
			closeNow = true
		}
		return closeNow
	}
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(drainWindow)) != nil {
		return false
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTimer(drainWindow)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				_ = rc.SetReadDeadline(time.Now())
				t.Reset(drainRepeat)
			}
		}
	}()
	_, _ = io.CopyN(io.Discard, r.Body, drainBytes)
	close(done)
	<-stopped // rc must not outlive the handler
	return false
}

// CloseConnection sends the answer and closes the connection of a refused body at
// once. The server would half-close it and wait 500 ms for the client to read:
// a sender that goes on sending fills the receive buffer of a socket nobody reads,
// and at a thousand refusals per second these sockets took 450 MiB (ADR-0003). The
// client may lose the answer to a reset: under pressure that is the better deal.
func CloseConnection(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	if c, _, err := rc.Hijack(); err == nil {
		_ = c.Close()
	}
}
