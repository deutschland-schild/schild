package agentapi

import (
	"bytes"
	"errors"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

type bufWriter struct {
	h      http.Header
	status int
	wrote  bool
	buf    bytes.Buffer
}

func (b *bufWriter) Header() http.Header { return b.h }
func (b *bufWriter) WriteHeader(code int) {
	if !b.wrote {
		b.status, b.wrote = code, true
	}
}
func (b *bufWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		b.WriteHeader(200)
	}
	if b.buf.Len() > contractapi.MaxBytes+1 {
		return 0, errors.New("response too large")
	}
	return b.buf.Write(p)
}

type countWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (c *countWriter) WriteHeader(code int) { c.status = code; c.ResponseWriter.WriteHeader(code) }
func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.n += int64(n)
	return n, err
}
func (c *countWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
