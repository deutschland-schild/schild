package integrationapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

// How an operation of the integration API reads its body and answers.

// Problem writes an RFC 9457 problem with a stable code.
func Problem(w http.ResponseWriter, status int, code, detail string) {
	problem.Write(w, status, code, detail)
}

// WriteJSON answers with v.
func WriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ReadBody reads the JSON body of a call. false: the caller has been answered.
func ReadBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.MaxBody+1))
	if err != nil || len(body) > contract.MaxBody || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		Problem(w, http.StatusBadRequest, "invalid", "Send application/json, at most 4 KiB.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		Problem(w, http.StatusBadRequest, "invalid", "The body is not valid JSON of this operation, or it holds a field the operation does not know.")
		return false
	}
	return true
}

// ReasonOK: a reason is 1 to 300 bytes of text without control characters.
func ReasonOK(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && len(s) <= contractapi.MaxReason && contractapi.Sanitize(s, contractapi.MaxReason) == s
}

// WithReason puts the reason of a change into its audit entry.
func WithReason(ctx context.Context, reason string) context.Context {
	if reason == "" {
		return ctx
	}
	if o, ok := audit_log.OriginOf(ctx); ok {
		o.Reason = reason
		return audit_log.WithOrigin(ctx, o)
	}
	return ctx
}
