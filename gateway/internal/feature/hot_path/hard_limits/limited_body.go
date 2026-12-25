package hard_limits

import (
	"errors"
	"io"
	"net/http"
	"syscall"

	"github.com/deutschland-schild/schild/contract/bodylimit"
)

// HasBody reports whether a request has a body: its declared length is above
// 0 or unknown (chunked, HTTP/2 and HTTP/3 without a length).
func HasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// BodyClass is the class of a request's body, from every Content-Type value.
func BodyClass(r *http.Request) string {
	return bodylimit.ClassifyValues(r.Header.Values("Content-Type"))
}

// LimitedBody reads the body of a request within the size limits.
type LimitedBody struct {
	body           io.Reader
	class          string
	limits         Limits
	bytesLeft      int64
	limitExceeded  bool
	limitedInFront bool // a body limit in front of schild ended the body, not this one
	bytesRead      int64
}

func NewLimitedBody(r *http.Request, lim Limits) *LimitedBody {
	lim = lim.WithDefaults()
	class := BodyClass(r)
	return &LimitedBody{body: r.Body, class: class, limits: lim, bytesLeft: bodylimit.LimitOf(class, lim.Raw, lim.Body)}
}

// CopyBody copies the request body to w within the size limits, for a gateway that has no
// rules to read it. It returns the bytes it read.
func CopyBody(w io.Writer, r *http.Request, lim Limits) (int64, error) {
	body := NewLimitedBody(r, lim)
	_, err := io.Copy(w, body)
	return body.bytesRead, body.Refusal(err)
}

func (l *LimitedBody) Read(p []byte) (int, error) {
	if l.bytesLeft < 0 {
		l.limitExceeded = true
		return 0, ErrBodyTooLarge
	}
	if int64(len(p)) > l.bytesLeft+1 {
		p = p[:l.bytesLeft+1]
	}
	n, err := l.body.Read(p)
	l.bytesLeft -= int64(n)
	l.bytesRead += int64(n)
	if l.bytesLeft < 0 {
		l.limitExceeded = true
		return n, ErrBodyTooLarge
	}
	var mbe *http.MaxBytesError
	if err != nil && errors.As(err, &mbe) {
		// A body limit in front of schild (Caddy's request_body max_size
		// wraps the body in http.MaxBytesReader): 413 as in stock Caddy,
		// not a read error.
		l.limitExceeded, l.limitedInFront = true, true
		return n, ErrBodyTooLarge
	}
	return n, err
}

func (l *LimitedBody) BytesRead() int64 { return l.bytesRead }

// Refusal is why the body was refused after a copy that ended with err, nil
// when all of it was read within the limits.
func (l *LimitedBody) Refusal(err error) error {
	if l.limitExceeded {
		if serr := sizeError(l.class, l.bytesRead, l.limits); serr != nil && !l.limitedInFront {
			return serr
		}
		return ErrBodyTooLarge
	}
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return ErrBodyBusy // our disk, not the client's fault
		}
		return ErrBodyRead
	}
	return nil
}
