package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
)

// How an operation of the dashboard API reads its body and answers. The types
// mirror contracts/api/client-dashboard.openapi.yaml.

// Problem is RFC 9457 problem details.
type Problem struct {
	Type     string       `json:"type"`
	Title    string       `json:"title"`
	Status   int          `json:"status"`
	Detail   string       `json:"detail,omitempty"`
	Instance string       `json:"instance,omitempty"`
	Code     string       `json:"code,omitempty"`
	Errors   []FieldError `json:"errors,omitempty"`
}

// FieldError points at an invalid input field.
type FieldError struct {
	Pointer string `json:"pointer"`
	Detail  string `json:"detail"`
}

// WriteJSON answers with v.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

var titles = map[string]string{
	"unauthenticated": "Not logged in", "csrf": "CSRF token missing or wrong", "forbidden": "Forbidden", "not_found": "Not found",
	"conflict": "Conflict", "invalid": "Invalid input", "rate_limited": "Too many attempts", "internal": "Internal error",
	"config_limit": "Set in the configuration",
}

// WriteProblem answers with a problem of the code.
func WriteProblem(w http.ResponseWriter, status int, code, detail string, errs []FieldError) {
	t := titles[code]
	if t == "" {
		t = http.StatusText(status)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Type: "https://schild.invalid/problems/" + code, Title: t, Status: status, Detail: detail, Code: code, Errors: errs})
}

// Invalid answers that the input is wrong, and in which fields.
func Invalid(w http.ResponseWriter, detail string, errs ...FieldError) {
	WriteProblem(w, http.StatusBadRequest, "invalid", detail, errs)
}

// Internal logs err and answers that it did not work.
func Internal(w http.ResponseWriter, log *slog.Logger, err error) {
	if log != nil {
		ratelog.Error(log, "dashboard", "err", err)
	}
	WriteProblem(w, http.StatusInternalServerError, "internal", "Das hat nicht geklappt. Versuch es bitte noch einmal; Details stehen im Server-Log.", nil)
}

// Written answers an error of a change whose entry in the audit log is written
// after it: the change stands, and the answer says so. It reports whether the
// entry is written; if not, the answer is made.
func Written(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return true
	}
	if log != nil {
		log.Error("audit log: the entry of a change could not be written; the change stands", "err", err)
	}
	WriteProblem(w, http.StatusInternalServerError, "audit_not_written", "Die Änderung ist gemacht, ihr Eintrag im Protokoll ließ sich aber nicht schreiben. Details stehen im Server-Log.", nil)
	return false
}

// bodyReadTimeout bounds reading a request body (at most 1 MiB). The
// dashboard server sets only ReadHeaderTimeout (a ReadTimeout would also
// end the event stream), so without it a client could hold a connection,
// login and setup included, by sending its body a byte at a time.
var bodyReadTimeout = 30 * time.Second

// Decode reads a JSON body strictly (unknown fields are errors).
func Decode(w http.ResponseWriter, r *http.Request, v any) bool {
	// The whole body (at most 1 MiB) must arrive within bodyReadTimeout.
	// The deadline is lifted once the body is read: net/http then watches
	// the connection with a background read, and a deadline that expired
	// would cancel the request's context while the handler still works.
	// After a failed read it stays, so the server does not wait for the
	// rest of a stalled body either. Writers without deadlines (tests)
	// report ErrNotSupported.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if err != nil {
		var ute *json.UnmarshalTypeError
		var fe []FieldError
		if errors.As(err, &ute) && ute.Field != "" {
			fe = append(fe, FieldError{Pointer: "/" + strings.ReplaceAll(ute.Field, ".", "/"), Detail: "falscher Typ"})
		} else if f, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			fe = append(fe, FieldError{Pointer: "/" + strings.Trim(f, `"`), Detail: "unbekanntes Feld"})
		}
		Invalid(w, "Die Anfrage ist kein gültiges JSON für diese Schnittstelle.", fe...)
		return false
	}
	_ = rc.SetReadDeadline(time.Time{})
	return true
}
