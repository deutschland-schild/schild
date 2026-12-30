// Package req holds the request type shared by every traffic generator. It is
// a leaf package so generators (legit, corpus, ...) and the plan assembler can
// all depend on it without an import cycle.
package req

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/testlab/internal/label"
)

// Request is one planned HTTP request with its ground-truth label. A plan is a
// deterministic, ordered slice of these; sending is a separate step so the
// plan can be counted and compared without touching the network.
type Request struct {
	Method  string            `json:"method"`
	Site    string            `json:"site"` // logical target name, e.g. "wp"
	Path    string            `json:"path"`
	Query   string            `json:"query,omitempty"`
	Body    []byte            `json:"body,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	SrcIP   string            `json:"src_ip,omitempty"`
	Label   label.Label       `json:"label"`
}

// HTTPRequest is the request as it goes to t. SrcIP and Label are not in it: how a target learns
// the source and the ground truth differs, so the sender adds them.
func (r Request) HTTPRequest(ctx context.Context, t Target) (*http.Request, error) {
	url := strings.TrimRight(t.BaseURL, "/") + r.Path
	if r.Query != "" {
		// A space would end the target in the request line, and a server answers 400 before
		// anybody sees the payload.
		url += "?" + strings.ReplaceAll(r.Query, " ", "%20")
	}
	httpReq, err := http.NewRequestWithContext(ctx, r.Method, url, bytes.NewReader(r.Body))
	if err != nil {
		return nil, err
	}
	if t.Host != "" {
		httpReq.Host = t.Host
	}
	for k, v := range r.Headers {
		httpReq.Header.Set(k, v)
	}
	return httpReq, nil
}

// Target maps a logical site name to where to send and how it runs.
type Target struct {
	Name    string `json:"name"`
	BaseURL string `json:"base_url"` // e.g. http://edge-wp:8080
	Host    string `json:"host"`     // Host header, e.g. wp.example
	Mode    string `json:"mode"`     // observe|review|autoblock
}
