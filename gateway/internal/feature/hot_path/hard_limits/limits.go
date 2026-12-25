// Package hard_limits says what no request may be over, whether rules inspect it or not: the
// size of the body, and the size and shape of everything in front of it (ADR-0003,
// contracts/body-limits.md).
//
// Precheck looks at what a request announces, before anybody reads the body. LimitedBody
// counts while it is read, for the plain copy of the gate (CopyBody) and for the transaction
// of the rules. Every refusal is a LimitError, with the status and the code of the answer.
package hard_limits

import (
	"errors"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/contract/bodylimit"
)

// Limits are the hard limits of a request. What is over them is refused in every mode.
type Limits struct {
	Body int64
	// Raw bounds a body of no known text or multipart type (ADR-0003), at most Body.
	Raw       int64
	Args      int
	JSONDepth int
	// QueryBytes bounds the raw query string, TargetBytes the request target
	// (path and query), Headers the number of header values, HeaderBytes
	// their total size (names and values, Host included) and Cookies the
	// number of cookies (each one is an argument for the CRS).
	QueryBytes  int
	TargetBytes int
	Headers     int
	HeaderBytes int
	Cookies     int
}

// LimitError is a hard limit violation with its HTTP status.
type LimitError struct {
	Status int
	Code   string
}

// Hard limit violations. They are rejected in every mode: a request that
// cannot be inspected never reaches the backend (M1, K3).
var (
	ErrBodyTooLarge    = &LimitError{Status: http.StatusRequestEntityTooLarge, Code: bodylimit.CodeTooLarge}
	ErrRawTooLarge     = &LimitError{Status: http.StatusRequestEntityTooLarge, Code: bodylimit.CodeRawTooLarge}
	ErrBodyEncoding    = &LimitError{Status: http.StatusUnsupportedMediaType, Code: "body_encoding"}
	ErrTooManyArgs     = &LimitError{Status: http.StatusBadRequest, Code: "too_many_args"}
	ErrJSONTooDeep     = &LimitError{Status: http.StatusBadRequest, Code: "json_too_deep"}
	ErrMultipartParts  = &LimitError{Status: http.StatusBadRequest, Code: "multipart_too_many_parts"}
	ErrBodyUnparseable = &LimitError{Status: http.StatusBadRequest, Code: "body_unparseable"}
	ErrBodyRead        = &LimitError{Status: http.StatusBadRequest, Code: bodylimit.CodeBodyRead}
	ErrTimeout         = &LimitError{Status: http.StatusServiceUnavailable, Code: "waf_timeout"}
	// ErrBusy: every evaluation slot was taken for longer than the queue wait.
	ErrBusy = &LimitError{Status: http.StatusServiceUnavailable, Code: "waf_busy"}
	// Request shape limits checked before any rule (ADR-0014 re-measurement,
	// finding 2): every argument, header and cookie costs evaluation memory
	// and CPU in Coraza, so their number and size are bounded up front.
	errQueryTooLong    = &LimitError{Status: http.StatusBadRequest, Code: "query_too_long"}
	errTargetTooLong   = &LimitError{Status: http.StatusRequestURITooLong, Code: "uri_too_long"}
	errTooManyHeaders  = &LimitError{Status: http.StatusBadRequest, Code: "too_many_headers"}
	errHeadersTooLarge = &LimitError{Status: http.StatusBadRequest, Code: "headers_too_large"}
	errTooManyCookies  = &LimitError{Status: http.StatusBadRequest, Code: "too_many_cookies"}
	// Body limits (ADR-0003, contracts/body-limits.md). They act in every mode and
	// write no incident. ErrBodyShare is a client over its share, ErrBodyShareBusy
	// the same on a shared address, which never gets a 429 (FEAT-05).
	ErrBodyShare     = &LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeClientShare}
	ErrBodyShareBusy = &LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeClientShare}
	ErrBodyBusy      = &LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeBusy}
	// ErrBodyWaitShare: a client or network holds its share of memory in bodies
	// waiting for the backend (ADR-0003), ErrBodyWaitShareBusy the same on a shared
	// address.
	ErrBodyWaitShare     = &LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeWaitingShare}
	ErrBodyWaitShareBusy = &LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeWaitingShare}
	// ErrRequestShare: a client or network holds its share of the requests
	// waiting for the backend (ADR-0003), ErrRequestShareBusy the same on a shared
	// address, ErrRequestBusy the whole gateway. No incident, in every mode.
	ErrRequestShare     = &LimitError{Status: http.StatusTooManyRequests, Code: bodylimit.CodeRequestShare}
	ErrRequestShareBusy = &LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeRequestShare}
	ErrRequestBusy      = &LimitError{Status: http.StatusServiceUnavailable, Code: bodylimit.CodeRequestBusy}
	// ErrClientGone: the client left, or stalled until a read timeout of the
	// server, while its body was read (ADR-0003). The status is what the request is
	// recorded with; a client that only stalled gets to read it.
	ErrClientGone = &LimitError{Status: http.StatusBadRequest, Code: bodylimit.CodeClientGone}
)

// DefaultLimits mirror the defaults of the settings (Body) and schild's fixed hard
// limits. Args 1000 is PHP's default max_input_vars, so a Laravel or
// WordPress backend never sees more anyway. The query, header and cookie
// limits are far above what browsers, Laravel, WordPress and Livewire send
// (nginx and Apache refuse request lines over 8 KiB by default; browsers send
// 10-20 headers in a few KiB), so they only stop requests built to be
// expensive. The request target may hold the whole query plus 8 KiB of path.
var DefaultLimits = Limits{Body: 13107200, Raw: bodylimit.DefaultRawLimitBytes, Args: 1000, JSONDepth: 64, QueryBytes: 32 << 10, TargetBytes: 40 << 10,
	Headers: 100, HeaderBytes: 64 << 10, Cookies: 150}

// WithDefaults takes DefaultLimits for each limit that is not set.
func (l Limits) WithDefaults() Limits {
	if l.Body <= 0 {
		l.Body = DefaultLimits.Body
	}
	if l.Raw <= 0 {
		l.Raw = DefaultLimits.Raw
	}
	if l.Args <= 0 {
		l.Args = DefaultLimits.Args
	}
	if l.JSONDepth <= 0 {
		l.JSONDepth = DefaultLimits.JSONDepth
	}
	if l.QueryBytes <= 0 {
		l.QueryBytes = DefaultLimits.QueryBytes
	}
	if l.TargetBytes <= 0 {
		l.TargetBytes = DefaultLimits.TargetBytes
	}
	if l.Headers <= 0 {
		l.Headers = DefaultLimits.Headers
	}
	if l.HeaderBytes <= 0 {
		l.HeaderBytes = DefaultLimits.HeaderBytes
	}
	if l.Cookies <= 0 {
		l.Cookies = DefaultLimits.Cookies
	}
	return l
}

func (e *LimitError) Error() string { return "waf: " + e.Code }

// IsLimit reports whether err is a hard limit violation.
func IsLimit(err error) (*LimitError, bool) {
	var le *LimitError
	if errors.As(err, &le) {
		return le, true
	}
	return nil, false
}

// Precheck runs the cheap checks before any rule: declared body size,
// compressed request bodies (cannot be inspected) and the request shape.
func Precheck(r *http.Request, lim Limits) error {
	lim = lim.WithDefaults()
	if err := sizeError(BodyClass(r), r.ContentLength, lim); err != nil {
		return err
	}
	if HasBody(r) && encoded(r.Header.Values("Content-Encoding")) {
		return ErrBodyEncoding
	}
	q := r.URL.RawQuery
	if len(q) > lim.QueryBytes {
		return errQueryTooLong
	}
	if q != "" && QueryArgs(q) > lim.Args {
		return ErrTooManyArgs
	}
	if TargetBytes(r) > lim.TargetBytes {
		return errTargetTooLong
	}
	// net/http keeps Host out of r.Header; the rules read it as a header.
	n, size := 0, len("Host")+len(r.Host)
	for k, vs := range r.Header {
		n += len(vs)
		for _, v := range vs {
			size += len(k) + len(v)
		}
	}
	if n > lim.Headers {
		return errTooManyHeaders
	}
	if size > lim.HeaderBytes {
		return errHeadersTooLarge
	}
	if CookieCount(r) > lim.Cookies {
		return errTooManyCookies
	}
	return nil
}

// TargetBytes is the length of the request target as the client sent it
// (path and query).
func TargetBytes(r *http.Request) int {
	if r.RequestURI != "" {
		return len(r.RequestURI)
	}
	return len(r.URL.RequestURI())
}

// encoded reports whether any Content-Encoding value names a coding other than
// identity. Every header line and every listed coding counts: a backend that
// decodes "identity" followed by "gzip" would see a body the rules never read.
func encoded(values []string) bool {
	for _, v := range values {
		for _, c := range strings.Split(v, ",") {
			if c = strings.TrimSpace(strings.ToLower(c)); c != "" && c != "identity" {
				return true
			}
		}
	}
	return false
}

// QueryArgs counts the arguments of a raw query string as Coraza splits them.
func QueryArgs(q string) int {
	if q == "" {
		return 0
	}
	return strings.Count(q, "&") + 1
}

// CookieCount counts the cookies of all Cookie headers.
func CookieCount(r *http.Request) int {
	n := 0
	for _, v := range r.Header.Values("Cookie") {
		if strings.TrimSpace(v) != "" {
			n += strings.Count(v, ";") + 1
		}
	}
	return n
}

// sizeError applies the size limits to n bytes of a body of class.
func sizeError(class string, n int64, lim Limits) error {
	switch bodylimit.CheckSize(class, n, lim.Raw, lim.Body) {
	case bodylimit.CodeTooLarge:
		return ErrBodyTooLarge
	case bodylimit.CodeRawTooLarge:
		return ErrRawTooLarge
	}
	return nil
}
