package impl

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// The types mirror contracts/api/client-dashboard.openapi.yaml. Nullable
// fields are pointers without omitempty (they are sent as null); optional
// fields use omitempty. The API contract tests validate every response
// against the OpenAPI component schemas.

// Problem is RFC 9457 problem details.
type Problem = dashboard.Problem

// FieldError points at an invalid input field.
type FieldError = dashboard.FieldError

func writeJSON(w http.ResponseWriter, status int, v any) { dashboard.WriteJSON(w, status, v) }

func problem(w http.ResponseWriter, status int, code, detail string, errs []FieldError) {
	dashboard.WriteProblem(w, status, code, detail, errs)
}

func invalid(w http.ResponseWriter, detail string, errs ...FieldError) {
	dashboard.Invalid(w, detail, errs...)
}

func (s *DashboardService) internal(w http.ResponseWriter, err error) {
	dashboard.Internal(w, s.Log, err)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return dashboard.Decode(w, r, v) }

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func tsp(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	v := ts(t)
	return &v
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
