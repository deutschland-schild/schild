package waitpage

import (
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/waitingpage"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/admission"
)

// ReasonOf is the fail-closed reason of a refused request that may
// get the waiting page (waf_busy, waf_timeout, body_busy, also for the request
// limits of ADR-0003), "" otherwise (not_ready,
// every other limit, a WAF block).
func ReasonOf(limit *hard_limits.LimitError, notReady bool) string {
	switch {
	case limit == hard_limits.ErrBusy:
		return waitingpage.ReasonWAFBusy
	case limit == hard_limits.ErrTimeout && !notReady:
		return waitingpage.ReasonWAFTimeout
	case limit == hard_limits.ErrBodyBusy, limit == admission.ErrBodyShareBusy, limit == admission.ErrBodyWaitShareBusy,
		limit == admission.ErrRequestBusy, limit == admission.ErrRequestShareBusy:
		return waitingpage.ReasonBodyBusy
	}
	return ""
}

// HeadersOf reads the request headers of the decision; a repeated
// header is its values joined with ", " (only then does this allocate).
func HeadersOf(h http.Header) waitingpage.Headers {
	return waitingpage.Headers{
		Accept: joined(h["Accept"]), AcceptLanguage: joined(h["Accept-Language"]), SecFetchDest: joined(h["Sec-Fetch-Dest"]),
		SecFetchMode: joined(h["Sec-Fetch-Mode"]), XRequestedWith: joined(h["X-Requested-With"]),
	}
}

func joined(v []string) string {
	switch len(v) {
	case 0:
		return ""
	case 1:
		return v[0]
	}
	return strings.Join(v, ", ")
}
