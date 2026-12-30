package internal

import (
	"bytes"
	"errors"
	"net/http"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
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
	if b.body.Len() > contract.MaxBytes+1 {
		return 0, errors.New("response too large")
	}
	return b.body.Write(p)
}

// writeProblem writes an RFC 9457 problem with a stable code.
func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	integration_api.Problem(w, status, code, detail)
}

func writeInvalidParameter(w http.ResponseWriter, param, detail string) {
	writeProblem(w, http.StatusBadRequest, "invalid", param+": "+detail)
}

func writeJSON(w http.ResponseWriter, v any) { integration_api.WriteJSON(w, v) }

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	return integration_api.ReadBody(w, r, v)
}

func reasonOK(s string) bool { return integration_api.ReasonOK(s) }

// sanitize escapes text an attacker or a customer wrote (contractapi.Sanitize).
func sanitize(s string, max int) string { return contractapi.Sanitize(s, max) }

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
