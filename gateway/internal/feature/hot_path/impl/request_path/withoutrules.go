package request_path

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
)

// A gateway without the module schild.waf, whose operator switched every rule
// repository off. Its requests pass without rules; the hard limits, the
// behaviour scenarios and the login detection work as ever.

// rulesOff reports that a request may pass without the module.
func (g *Gate) rulesOff() bool { return g.RulesOff != nil && g.RulesOff() }

// holdBody takes the place of an InspectStage: it reads the body within the hard
// size limits, and no rule matches.
func holdBody(r *http.Request, request hot_path.InspectRequest) (hot_path.Inspection, error) {
	b := &plainBody{gone: request.BodyGone}
	if !hard_limits.HasBody(r) {
		return b, nil
	}
	b.held = true
	if _, err := hard_limits.CopyBody(b, r, request.Limits); err != nil {
		return b, &hot_path.BodyReadError{Err: err}
	}
	return b, nil
}

// plainBody is a body no rule reads: in memory up to
// bodylimit.WaitingMemoryBodyBytes, a larger one in a temp file.
type plainBody struct {
	held bool // the request has a body
	gone func()
	mem  bytes.Buffer
	file *os.File
	n    int64
}

func (*plainBody) Findings() hot_path.InspectionFindings { return hot_path.InspectionFindings{} }

func (*plainBody) Parameters() []string { return nil }

func (*plainBody) Duration() time.Duration { return 0 }

func (b *plainBody) BodyBytes() int64 { return b.n }

// Write moves the body to a file once it is too large for memory.
func (b *plainBody) Write(p []byte) (int, error) {
	if b.file == nil && !bodylimit.WaitsInMemory(b.n+int64(len(p))) {
		// The name is one the start cleans up and the spool metric measures.
		f, err := os.CreateTemp("", bodylimit.TempFilePrefixes[0]+"-plain*")
		if err != nil {
			return 0, err
		}
		b.file = f
		if _, err := f.Write(b.mem.Bytes()); err != nil {
			return 0, err
		}
		b.mem = bytes.Buffer{}
	}
	n, err := len(p), error(nil)
	if b.file != nil {
		n, err = b.file.Write(p)
	} else {
		b.mem.Write(p)
	}
	b.n += int64(n)
	return n, err
}

func (b *plainBody) Body() (io.Reader, error) {
	if !b.held {
		return nil, nil
	}
	if b.file != nil {
		return io.NewSectionReader(b.file, 0, b.n), nil
	}
	return bytes.NewReader(b.mem.Bytes()), nil
}

// Close removes the file: nobody else knows of it.
func (b *plainBody) Close() (err error) {
	if b.gone == nil {
		return nil
	}
	if b.file != nil {
		_ = b.file.Close()
		err = os.Remove(b.file.Name())
	}
	b.gone()
	b.gone = nil
	return err
}

var _ hot_path.Inspection = (*plainBody)(nil)
