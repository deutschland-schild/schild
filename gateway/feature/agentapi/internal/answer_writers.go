package internal

import (
	"bytes"
	"errors"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// bufferedAnswer keeps an answer until its size is known.
type bufferedAnswer struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (b *bufferedAnswer) Header() http.Header { return b.header }
func (b *bufferedAnswer) WriteHeader(code int) {
	if !b.wrote {
		b.status, b.wrote = code, true
	}
}
func (b *bufferedAnswer) Write(p []byte) (int, error) {
	if !b.wrote {
		b.WriteHeader(200)
	}
	if b.body.Len() > contractapi.MaxBytes+1 {
		return 0, errors.New("response too large")
	}
	return b.body.Write(p)
}

// countingAnswer passes a stream on and counts its bytes for the call log.
type countingAnswer struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (c *countingAnswer) WriteHeader(code int) { c.status = code; c.ResponseWriter.WriteHeader(code) }
func (c *countingAnswer) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.bytes += int64(n)
	return n, err
}
func (c *countingAnswer) Unwrap() http.ResponseWriter { return c.ResponseWriter }
