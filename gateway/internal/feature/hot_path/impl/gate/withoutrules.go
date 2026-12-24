package gate

import (
	"bytes"
	"io"
	"net/http"
	"os"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// A gateway without the module schild.waf, whose operator switched every rule
// repository off. Its requests pass without rules; the hard limits, the
// behaviour scenarios and the login detection work as ever.

// rulesOff reports that a request may pass without the module.
func (g *Gate) rulesOff() bool { return g.RulesOff != nil && g.RulesOff() }

// bodyStore keeps the body of a request until it is handed to the backend: the
// transaction of the WAF, or plainBody.
type bodyStore interface {
	// RequestBodyReader reads the body from its start.
	RequestBodyReader() (io.Reader, error)
	Close() error
}

// withoutRules takes the place of wafPhases: it reads the body within the hard
// size limits, and no rule matches.
func (g *Gate) withoutRules(w http.ResponseWriter, r *http.Request, ri *reqInfo, set *Settings, ev *requestEval) bool {
	*ev = requestEval{tx: &plainBody{}, owned: true}
	if _, err := g.readBody(w, r, ri, nil, set, ev); err != nil {
		return false
	}
	ri.analysis = &waf.Analysis{}
	return true
}

// plainBody is a body no rule reads: in memory up to
// bodylimit.WaitingMemoryBodyBytes, a larger one in a temp file.
type plainBody struct {
	mem  bytes.Buffer
	file *os.File
	n    int64
}

func (b *plainBody) read(r *http.Request, lim hard_limits.Limits) (io.Reader, int64, error) {
	if !hard_limits.HasBody(r) {
		return nil, 0, nil
	}
	n, err := hard_limits.CopyBody(b, r, lim)
	if err != nil {
		return nil, n, err
	}
	rd, err := b.RequestBodyReader()
	return rd, n, err
}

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

func (b *plainBody) RequestBodyReader() (io.Reader, error) {
	if b.file != nil {
		return io.NewSectionReader(b.file, 0, b.n), nil
	}
	return bytes.NewReader(b.mem.Bytes()), nil
}

// Close removes the file: nobody else knows of it.
func (b *plainBody) Close() error {
	if b.file == nil {
		return nil
	}
	_ = b.file.Close()
	return os.Remove(b.file.Name())
}
