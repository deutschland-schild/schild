package waf

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/deutschland-schild/schild/contract/bodylimit"
)

// BodyInfo describes a buffered request body for the cost estimate.
type BodyInfo struct {
	Bytes int64
	// Args: urlencoded arguments, JSON keys and values, multipart parts.
	Args int
	// Files: a body of the class multipart (file content is cheap to inspect;
	// the CRS looks at names and headers of the parts, not at the content). Any
	// other body is text for the rules, whatever its header says (ADR-0003).
	Files bool
	// Text: the bytes of a multipart body the rules read as text, its parts
	// without a file name.
	Text int64
}

type limitedReader struct {
	body           io.Reader
	bytesLeft      int64
	limitExceeded  bool
	limitedInFront bool // a body limit in front of schild ended the body, not this one
	bytesRead      int64
}

// ProcessHeaders feeds connection, URI and headers into tx and runs phase 1.
func ProcessHeaders(tx types.Transaction, r *http.Request, clientIP string, clientPort int) {
	_, sport := splitPort(r.Context().Value(http.LocalAddrContextKey))
	tx.ProcessConnection(clientIP, clientPort, "", sport)
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	// Coraza cuts the URI at the first '#' as a fragment, but net/http keeps a
	// raw '#' in the request target as part of the path or query, and the proxy
	// forwards everything after it (escaped in the path). Unescaped,
	// "/a#?id=1'--" would reach the backend with id while no rule saw an
	// argument; only CRS 920610 (5 points) noticed the '#'. Escaped, the rules
	// see the path and arguments the backend gets.
	uri = strings.ReplaceAll(uri, "#", "%23")
	tx.ProcessURI(uri, r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		tx.SetServerName(host)
	}
	if len(r.TransferEncoding) > 0 {
		tx.AddRequestHeader("Transfer-Encoding", r.TransferEncoding[0])
	} else if r.Header.Get("Content-Length") == "" && r.ContentLength > 0 {
		// net/http keeps the length in r.ContentLength; CRS 920180 needs the header.
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	tx.ProcessRequestHeaders()
}

func splitPort(v any) (string, int) {
	a, ok := v.(net.Addr)
	if !ok || a == nil {
		return "", 0
	}
	h, p, err := net.SplitHostPort(a.String())
	if err != nil {
		return "", 0
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

// HasBody reports whether a request has a body: its declared length is above
// 0 or unknown (chunked, HTTP/2 and HTTP/3 without a length).
func HasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// BodyClass is the class of a request's body, from every Content-Type value.
func BodyClass(r *http.Request) string {
	return bodylimit.ClassifyValues(r.Header.Values("Content-Type"))
}

// corazaMultipart reports whether Coraza picks its multipart parser for this
// Content-Type value, in its own words (Transaction.AddRequestHeader). It is
// wider than the class: a longer subtype is parsed there and raw here.
func corazaMultipart(contentType string) bool {
	return strings.HasPrefix(strings.TrimSpace(strings.ToLower(contentType)), bodylimit.MultipartForm)
}

// ReadBody buffers the request body into tx (Coraza keeps up to 128 KiB in
// memory and spills the rest to a temporary file), enforces the hard size
// limit and the structural parse limits, and returns a reader with the
// complete body for the backend. It never runs phase 2.
func ReadBody(tx types.Transaction, r *http.Request, lim Limits) (io.Reader, int64, error) {
	rd, info, err := ReadBodyInfo(tx, r, lim)
	return rd, info.Bytes, err
}

// ReadBodyInfo is ReadBody that also reports the body's shape.
func ReadBodyInfo(tx types.Transaction, r *http.Request, lim Limits) (io.Reader, BodyInfo, error) {
	lim = lim.norm()
	if !HasBody(r) {
		return nil, BodyInfo{}, nil
	}
	ct := r.Header.Get("Content-Type")
	class := BodyClass(r)
	if tx.IsRuleEngineOff() || !tx.IsRequestBodyAccessible() {
		// Coraza would buffer nothing and the backend would get an empty
		// body. Build refuses the operator rules that lead here
		// (checkEngineSettings); this is the net behind it.
		return nil, BodyInfo{}, ErrBodyBusy
	}
	lr := &limitedReader{body: r.Body, bytesLeft: bodylimit.LimitOf(class, lim.Raw, lim.Body)}
	_, _, err := tx.ReadRequestBodyFrom(lr)
	info := BodyInfo{Bytes: lr.bytesRead}
	if err := lr.refusal(class, err, lim); err != nil {
		return nil, info, err
	}
	info.Args, err = checkStructureValues(tx, r.Header.Values("Content-Type"), lim)
	if err != nil {
		return nil, info, err
	}
	info.Files = class == bodylimit.BodyMultipart
	if info.Files {
		rd, err := tx.RequestBodyReader()
		if err != nil {
			return nil, info, ErrBodyRead
		}
		info.Text = multipartText(ct, rd, info.Bytes)
	}
	fwd, err := tx.RequestBodyReader()
	if err != nil {
		return nil, info, ErrBodyRead
	}
	return fwd, info, nil
}

// CopyBody copies the request body to w within the hard size limits, for a
// gateway that has no rules to read it.
func CopyBody(w io.Writer, r *http.Request, lim Limits) (BodyInfo, error) {
	lim = lim.norm()
	class := BodyClass(r)
	lr := &limitedReader{body: r.Body, bytesLeft: bodylimit.LimitOf(class, lim.Raw, lim.Body)}
	_, err := io.Copy(w, lr)
	return BodyInfo{Bytes: lr.bytesRead, Files: class == bodylimit.BodyMultipart}, lr.refusal(class, err, lim)
}

func (l *limitedReader) Read(p []byte) (int, error) {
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

// refusal is why the body was refused after a copy that ended with err, nil
// when all of it was read within the limits.
func (l *limitedReader) refusal(class string, err error, lim Limits) error {
	if l.limitExceeded {
		if serr := sizeError(class, l.bytesRead, lim); serr != nil && !l.limitedInFront {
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

// multipartText counts the bytes of the parts Coraza hands to the rules as
// arguments, not as files. A part counts as a file only when mime/multipart
// finds a file name, and a body it cannot read to the end counts as text
// whole: an estimate that is too high costs the sender a heavy slot, one that
// is too low costs everybody else a reserved slot.
func multipartText(contentType string, body io.Reader, total int64) int64 {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return total
	}
	mr := multipart.NewReader(body, params["boundary"])
	var text int64
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return text
		}
		if err != nil {
			return total
		}
		n, err := io.Copy(io.Discard, p)
		if err != nil {
			return total
		}
		if p.FileName() == "" {
			text += n
		}
	}
}

// checkStructureValues checks the body for every Content-Type value that can
// pick a parser, in Coraza or in a backend. The rules that pick Coraza's JSON
// parser (200001, 200006) read every value, so with only the first one
// checked a second "Content-Type: application/json" got the JSON past the
// depth and syntax check. A form is counted for every value too, which is
// stricter than Coraza. Multipart counts for the first value only, the one
// Coraza takes (Transaction.AddRequestHeader). It returns the largest number
// of arguments a value led to.
func checkStructureValues(tx types.Transaction, values []string, lim Limits) (int, error) {
	var checkedForm, checkedJSON bool
	maxArgs := 0
	run := func(ct string) error {
		rd, err := tx.RequestBodyReader()
		if err != nil {
			return ErrBodyRead
		}
		n, err := checkStructure(ct, rd, lim)
		if err != nil {
			return err
		}
		if n > maxArgs {
			maxArgs = n
		}
		return nil
	}
	for i, v := range values {
		mt, _, _ := mime.ParseMediaType(v)
		switch {
		case mt == "application/x-www-form-urlencoded":
			if checkedForm {
				continue
			}
			checkedForm = true
			if err := run(v); err != nil {
				return maxArgs, err
			}
		case isJSONMediaType(mt, v):
			if checkedJSON {
				continue
			}
			checkedJSON = true
			if err := run(v); err != nil {
				return maxArgs, err
			}
		case i == 0 && corazaMultipart(v):
			if err := run(v); err != nil {
				return maxArgs, err
			}
		}
	}
	return maxArgs, nil
}

// corazaJSON is what rules 200001 and 200006 match, both prefixes on the
// lowercased value: "application/json x" and "application/a+json-seq" pick
// Coraza's JSON parser too, though they are no JSON media type to Go.
var corazaJSON = regexp.MustCompile(`^application/(?:json|[a-z0-9.-]+[+]json)`)

// isJSONMediaType reports whether a Content-Type value names JSON, to a
// backend (the parsed media type mt) or to Coraza (the raw value).
func isJSONMediaType(mt, raw string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json") ||
		corazaJSON.MatchString(strings.TrimSpace(strings.ToLower(raw)))
}

// checkStructure counts arguments, JSON depth and multipart parts without
// parsing values, so that Coraza never silently drops arguments beyond
// SecArgumentsLimit (a classic bypass). It returns the number of arguments
// (urlencoded arguments, JSON keys and values, multipart parts).
func checkStructure(contentType string, body io.Reader, lim Limits) (int, error) {
	mt, params, _ := mime.ParseMediaType(contentType)
	br := bufio.NewReaderSize(body, 32<<10)
	switch {
	case mt == "application/x-www-form-urlencoded":
		n := 1
		for {
			b, err := br.ReadByte()
			if err != nil {
				break
			}
			if b == '&' {
				n++
				if n > lim.Args {
					return n, ErrTooManyArgs
				}
			}
		}
		return n, nil
	case isJSONMediaType(mt, contentType):
		return scanJSON(br, lim)
	case corazaMultipart(contentType):
		// A value Go cannot parse has no parameters. Coraza fails on it too, but
		// only in phase 2.
		boundary := params["boundary"]
		if boundary == "" {
			return 0, ErrBodyUnparseable
		}
		delim := []byte("--" + boundary)
		count := 0
		var carry []byte
		buf := make([]byte, 32<<10)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				data := make([]byte, 0, len(carry)+n)
				data = append(append(data, carry...), buf[:n]...)
				count += bytes.Count(data, delim)
				// a delimiter cannot fit completely into the carry, so it is never counted twice
				k := len(delim) - 1
				if k > len(data) {
					k = len(data)
				}
				carry = append(carry[:0], data[len(data)-k:]...)
			}
			if err != nil {
				break
			}
		}
		if count-1 > lim.Args {
			return count - 1, ErrMultipartParts
		}
		return max(count-1, 0), nil
	}
	return 0, nil
}

// scanJSON checks depth, value count and syntax with a streaming decoder.
// Coraza's JSON processor (gjson) accepts broken JSON silently, which would
// let the WAF and the backend see different arguments.
func scanJSON(br *bufio.Reader, lim Limits) (int, error) {
	dec := json.NewDecoder(br)
	dec.UseNumber()
	depth, values := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if values == 0 || depth != 0 {
				return values, ErrBodyUnparseable
			}
			return values, nil
		}
		if err != nil {
			return values, ErrBodyUnparseable
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if depth == 0 && values > 0 {
					return values, ErrBodyUnparseable // second top-level value
				}
				depth++
				if depth > lim.JSONDepth {
					return values, ErrJSONTooDeep
				}
				values++
			default:
				depth--
			}
		default:
			if depth == 0 && values > 0 {
				return values, ErrBodyUnparseable
			}
			values++
			if values > lim.Args*2 { // keys and values
				return values, ErrTooManyArgs
			}
		}
	}
}
