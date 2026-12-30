// Package problem writes the errors of the agent API and the integration API:
// problem details of RFC 9457 with a stable code.
package problem

import (
	"encoding/json"
	"net/http"
)

// FieldError points at an invalid input field.
type FieldError struct {
	Pointer string `json:"pointer"`
	Detail  string `json:"detail"`
}

type body struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail,omitempty"`
	Code   string       `json:"code"`
	Errors []FieldError `json:"errors,omitempty"`
}

var titles = map[string]string{"invalid": "Invalid input", "monitoring_off": "Monitoring off", "too_many_points": "Too many points",
	"rate_limited": "Too many subscribers", "internal": "Internal error"}

// Write answers with a problem.
func Write(w http.ResponseWriter, status int, code, detail string, errs ...FieldError) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	t := titles[code]
	if t == "" {
		t = http.StatusText(status)
	}
	_ = json.NewEncoder(w).Encode(body{Type: "https://schild.invalid/problems/" + code, Title: t, Status: status, Detail: detail, Code: code, Errors: errs})
}
