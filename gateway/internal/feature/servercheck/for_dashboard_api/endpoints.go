package for_dashboard_api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// enrolmentRequest is the body of createEnrolment.
type enrolmentRequest struct {
	Label      string `json:"label,omitempty"`
	TTLMinutes int    `json:"ttl_minutes,omitempty"`
}

// confirmRequest is the body of confirmAgent.
type confirmRequest struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label,omitempty"`
}

// revokeRequest is the body of revokeAgent.
type revokeRequest struct {
	Note string `json:"note,omitempty"`
}

// findingRequest is the body of acceptHostFinding, and without the note that of
// reopenHostFinding.
type findingRequest struct {
	ID      string  `json:"id"`
	Subject *string `json:"subject,omitempty"`
	Note    string  `json:"note,omitempty"`
}

var (
	findingIDRe   = regexp.MustCompile(`^[a-z]+\.[a-z_]+$`)
	hostIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	fingerprintRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type hostEndpoints struct {
	hosts servercheck.CheckedHosts
	audit *auditlog.Log
	log   *slog.Logger
}

// Endpoints of the Server section (FEAT-16). They write a change into audit, and into log
// the errors that are not the caller's.
func Endpoints(hosts servercheck.CheckedHosts, audit *auditlog.Log, log *slog.Logger) []dashboard.Endpoint {
	e := &hostEndpoints{hosts: hosts, audit: audit, log: log}
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/hosts", Operation: "listHosts", Handler: e.listHosts},
		{Method: "POST", Path: "/hosts/local/check", Operation: "runLocalCheck", Handler: e.runLocalCheck},
		{Method: "GET", Path: "/hosts/{host_id}", Operation: "getHost", Handler: e.getHost},
		{Method: "POST", Path: "/hosts/{host_id}/findings/accept", Operation: "acceptHostFinding", Handler: e.acceptHostFinding},
		{Method: "POST", Path: "/hosts/{host_id}/findings/reopen", Operation: "reopenHostFinding", Handler: e.reopenHostFinding},
		{Method: "GET", Path: "/agents", Operation: "listAgents", Handler: e.listAgents},
		{Method: "POST", Path: "/agents/enrolments", Operation: "createEnrolment", Handler: e.createEnrolment},
		{Method: "POST", Path: "/agents/{agent_id}/confirm", Operation: "confirmAgent", Handler: e.confirmAgent},
		{Method: "POST", Path: "/agents/{agent_id}/revoke", Operation: "revokeAgent", Handler: e.revokeAgent},
	}
}

func writeHostProblem(w http.ResponseWriter, status int, code, title, detail string, errs []dashboard.FieldError) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(dashboard.Problem{Type: "https://schild.invalid/problems/" + code, Title: title, Status: status, Detail: detail, Code: code, Errors: errs})
}

func (e *hostEndpoints) refuseWhenNotAvailable(w http.ResponseWriter) bool {
	if !e.hosts.Available() {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Der Server-Check ist nicht verfügbar. Warum, steht im Log von schild.", nil)
		return true
	}
	return false
}

func pageParams(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			dashboard.Invalid(w, "limit muss zwischen 1 und 500 liegen.", dashboard.FieldError{Pointer: "/limit", Detail: "1 bis 500"})
			return "", 0, false
		}
		limit = n
	}
	return r.URL.Query().Get("cursor"), limit, true
}

// pageOf cuts a list with an opaque offset cursor.
func pageOf[T any](items []T, cursor string, limit int) ([]T, *string, error) {
	off := 0
	if cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, nil, err
		}
		if off, err = strconv.Atoi(strings.TrimPrefix(string(b), "o:")); err != nil || off < 0 {
			return nil, nil, errors.New("bad cursor")
		}
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if off > len(items) {
		off = len(items)
	}
	end := min(off+limit, len(items))
	var next *string
	if end < len(items) {
		c := base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
		next = &c
	}
	page := items[off:end]
	if page == nil {
		page = []T{}
	}
	return page, next, nil
}

func (e *hostEndpoints) listHosts(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if !e.hosts.Available() {
		// Not configured: an empty page, so the dashboard can say how to set it up.
		dashboard.WriteJSON(w, 200, HostPage{Items: []HostSummary{}})
		return
	}
	cursor, limit, ok := pageParams(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "ok", "findings", "silent", "waiting", "revoked":
	default:
		dashboard.Invalid(w, "Unbekannter Status.", dashboard.FieldError{Pointer: "/status", Detail: "ok, findings, silent, waiting oder revoked"})
		return
	}
	hs, err := e.hosts.Hosts(r.Context())
	if err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	var sel []HostSummary
	for _, h := range hs {
		if status == "" || h.Status == status {
			sel = append(sel, hostSummaryOf(h))
		}
	}
	items, next, err := pageOf(sel, cursor, limit)
	if err != nil {
		dashboard.Invalid(w, "Ungültiger Cursor.", dashboard.FieldError{Pointer: "/cursor", Detail: "ungültig"})
		return
	}
	dashboard.WriteJSON(w, 200, HostPage{Items: items, NextCursor: next})
}

func (e *hostEndpoints) getHost(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	id := r.PathValue("host_id")
	if !hostIDRe.MatchString(id) {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Server gibt es nicht.", nil)
		return
	}
	d, err := e.hosts.Host(r.Context(), id)
	if errors.Is(err, servercheck.ErrNotFound) {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Server gibt es nicht.", nil)
		return
	}
	if err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	dashboard.WriteJSON(w, 200, hostDetailOf(d))
}

// findingInput reads and checks the body of accept and reopen.
func (e *hostEndpoints) findingInput(w http.ResponseWriter, r *http.Request, withNote bool) (hostID, id, subject, note string, ok bool) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	hostID = r.PathValue("host_id")
	if !hostIDRe.MatchString(hostID) {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Server gibt es nicht.", nil)
		return
	}
	var in findingRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if len(in.ID) > 64 || !findingIDRe.MatchString(in.ID) {
		dashboard.Invalid(w, "Unbekannte Prüfung.", dashboard.FieldError{Pointer: "/id", Detail: "Kennung einer Prüfung, zum Beispiel ports.public_service"})
		return
	}
	if in.Subject != nil {
		if subject = *in.Subject; subject == "" || len(subject) > 128 {
			dashboard.Invalid(w, "Der Gegenstand des Befunds ist leer oder zu lang.", dashboard.FieldError{Pointer: "/subject", Detail: "1 bis 128 Zeichen"})
			return
		}
	}
	if !withNote && in.Note != "" {
		dashboard.Invalid(w, "Beim Öffnen gibt es keine Notiz.", dashboard.FieldError{Pointer: "/note", Detail: "nicht erlaubt"})
		return
	}
	if utf8.RuneCountInString(in.Note) > 200 || strings.ContainsFunc(in.Note, unicode.IsControl) {
		dashboard.Invalid(w, "Die Notiz ist eine Zeile mit höchstens 200 Zeichen.", dashboard.FieldError{Pointer: "/note", Detail: "eine Zeile, höchstens 200 Zeichen"})
		return
	}
	return hostID, in.ID, subject, strings.TrimSpace(in.Note), true
}

func (e *hostEndpoints) acceptHostFinding(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	hostID, id, subject, note, ok := e.findingInput(w, r, true)
	if !ok {
		return
	}
	d, err := e.hosts.AcceptFinding(r.Context(), hostID, id, subject, note)
	switch {
	case errors.Is(err, servercheck.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Befund gibt es im neuesten Bericht nicht mehr. Lade die Seite neu.", nil)
	case errors.Is(err, servercheck.ErrTooManyAccepted):
		writeHostProblem(w, http.StatusConflict, "conflict", "Zu viele akzeptierte Befunde",
			"Für diesen Server sind schon 200 Befunde akzeptiert. Öffne erst welche wieder, die es nicht mehr braucht.", nil)
	case err != nil:
		dashboard.Internal(w, e.log, err)
	default:
		if e.writeAuditEntry(w, r, "host_finding.accept", id, note, nil, findingState(hostID, id, subject)) {
			dashboard.WriteJSON(w, 200, hostDetailOf(d))
		}
	}
}

// findingState is what the host_finding actions record: the server, the
// check and what the finding is about.
func findingState(host, finding, object string) map[string]any {
	m := map[string]any{"host": host, "finding": finding}
	if object != "" {
		m["object"] = object
	}
	return m
}

// writeAuditEntry writes the entry of a change of the server check. Its tables
// are kept by their own package under its own lock, so the entry is written
// after the change and before the answer; false when it could not be
// written (the answer is made).
func (e *hostEndpoints) writeAuditEntry(w http.ResponseWriter, r *http.Request, action, subject, reason string, before, after any) bool {
	o, _ := auditlog.OriginOf(r.Context())
	en := o.Entry(action)
	en.Subject, en.Reason, en.Before, en.After = subject, reason, before, after
	return dashboard.Written(w, e.log, e.audit.Write(r.Context(), en))
}

func (e *hostEndpoints) reopenHostFinding(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	hostID, id, subject, _, ok := e.findingInput(w, r, false)
	if !ok {
		return
	}
	d, err := e.hosts.ReopenFinding(r.Context(), hostID, id, subject)
	switch {
	case errors.Is(err, servercheck.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Dieser Befund ist nicht als akzeptiert markiert.", nil)
	case err != nil:
		dashboard.Internal(w, e.log, err)
	default:
		if e.writeAuditEntry(w, r, "host_finding.reopen", id, "", findingState(hostID, id, subject), nil) {
			dashboard.WriteJSON(w, 200, hostDetailOf(d))
		}
	}
}

func (e *hostEndpoints) runLocalCheck(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	run, err := e.hosts.RequestLocalCheck(r.Context())
	switch {
	case errors.Is(err, servercheck.ErrCheckRunning):
		writeHostProblem(w, http.StatusConflict, "check_running", "Prüfung läuft bereits",
			"Eine Prüfung ist schon angefordert oder läuft. Das Ergebnis erscheint hier, sobald sie fertig ist.", nil)
	case errors.Is(err, servercheck.ErrCheckUnavailable):
		writeHostProblem(w, http.StatusServiceUnavailable, "check_unavailable", "Prüfung von hier aus nicht möglich",
			"Der Server-Check läuft außerhalb des Containers über den systemd-Timer (einmal am Tag). Sofort prüfen kannst du auf dem Server mit: sudo systemctl start schild-check.service. Ist er dort noch nicht eingerichtet: sudo schild check install", nil)
	case err != nil:
		dashboard.Internal(w, e.log, err)
	default:
		dashboard.WriteJSON(w, http.StatusAccepted, LocalCheckRun{RequestedAt: formatTime(run.RequestedAt), State: run.State})
	}
}

func (e *hostEndpoints) listAgents(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if !e.hosts.Available() {
		dashboard.WriteJSON(w, 200, AgentPage{Items: []Agent{}})
		return
	}
	cursor, limit, ok := pageParams(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "pending", "enrolled", "revoked":
	default:
		dashboard.Invalid(w, "Unbekannter Status.", dashboard.FieldError{Pointer: "/status", Detail: "pending, enrolled oder revoked"})
		return
	}
	as, err := e.hosts.Agents(r.Context(), status)
	if err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	views := make([]Agent, 0, len(as))
	for _, a := range as {
		views = append(views, agentOf(a))
	}
	items, next, err := pageOf(views, cursor, limit)
	if err != nil {
		dashboard.Invalid(w, "Ungültiger Cursor.", dashboard.FieldError{Pointer: "/cursor", Detail: "ungültig"})
		return
	}
	dashboard.WriteJSON(w, 200, AgentPage{Items: items, NextCursor: next})
}

func (e *hostEndpoints) createEnrolment(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	var in enrolmentRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if len(in.Label) > 64 || (in.TTLMinutes != 0 && (in.TTLMinutes < 5 || in.TTLMinutes > 1440)) {
		dashboard.Invalid(w, "Bezeichnung höchstens 64 Zeichen, Gültigkeit 5 bis 1440 Minuten.")
		return
	}
	enrolment, err := e.hosts.NewEnrolment(r.Context(), in.Label, in.TTLMinutes, r.Host)
	if errors.Is(err, servercheck.ErrAgentsDisabled) {
		writeHostProblem(w, http.StatusConflict, "conflict", "Agents sind nicht eingeschaltet",
			"Schalte zuerst agents.enabled unter apps.schild.modules.servercheck im JSON von Caddy ein und lade die Datei mit schild reload --config DATEI.", nil)
		return
	}
	if err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	// The enrolment holds a one-time code: the entry names the label and
	// the time it is valid, nothing of the code.
	after := map[string]any{"ttl_minutes": in.TTLMinutes}
	if in.Label != "" {
		after["label"] = in.Label
	}
	if !e.writeAuditEntry(w, r, "host_agent.enrol", "", "", nil, after) {
		return
	}
	dashboard.WriteJSON(w, http.StatusCreated, enrolmentOf(enrolment))
}

func (e *hostEndpoints) writeAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, servercheck.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Agent gibt es nicht.", nil)
	case errors.Is(err, servercheck.ErrFingerprintMismatch):
		writeHostProblem(w, http.StatusConflict, "fingerprint_mismatch", "Fingerabdruck stimmt nicht",
			"Der Fingerabdruck passt nicht zum Schlüssel dieses Agents. Vergleich ihn noch einmal mit der Ausgabe von schild-agent enrol.",
			[]dashboard.FieldError{{Pointer: "/fingerprint", Detail: "stimmt nicht"}})
	case errors.Is(err, servercheck.ErrAgentOfConfig):
		writeHostProblem(w, http.StatusConflict, "config_agent", "Agent steht in der Konfiguration",
			"Dieser Agent ist im JSON von Caddy unter apps.schild.modules.servercheck eingetragen. Widerrufe ihn dort mit revoked: true.", nil)
	case errors.Is(err, servercheck.ErrAgentChanged):
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Der Agent ist nicht mehr in dem Zustand, den du gesehen hast. Lade die Liste neu.", nil)
	default:
		dashboard.Internal(w, e.log, err)
	}
}

func (e *hostEndpoints) confirmAgent(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	var in confirmRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if !fingerprintRe.MatchString(in.Fingerprint) || len(in.Label) > 64 {
		dashboard.Invalid(w, "Der Fingerabdruck hat die Form sha256:<64 Hex-Zeichen>.", dashboard.FieldError{Pointer: "/fingerprint", Detail: "sha256:<64 hex>"})
		return
	}
	a, err := e.hosts.ConfirmAgent(r.Context(), r.PathValue("agent_id"), in.Fingerprint, in.Label)
	if err != nil {
		e.writeAgentError(w, err)
		return
	}
	after := map[string]any{"fingerprint": in.Fingerprint}
	if in.Label != "" {
		after["label"] = in.Label
	}
	if !e.writeAuditEntry(w, r, "host_agent.confirm", r.PathValue("agent_id"), "", nil, after) {
		return
	}
	dashboard.WriteJSON(w, 200, agentOf(*a))
}

func (e *hostEndpoints) revokeAgent(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	if e.refuseWhenNotAvailable(w) {
		return
	}
	var in revokeRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if len(in.Note) > 500 {
		dashboard.Invalid(w, "Die Notiz darf höchstens 500 Zeichen haben.", dashboard.FieldError{Pointer: "/note", Detail: "höchstens 500 Zeichen"})
		return
	}
	a, err := e.hosts.RevokeAgent(r.Context(), r.PathValue("agent_id"), in.Note)
	if err != nil {
		e.writeAgentError(w, err)
		return
	}
	if !e.writeAuditEntry(w, r, "host_agent.revoke", r.PathValue("agent_id"), in.Note, nil, nil) {
		return
	}
	dashboard.WriteJSON(w, 200, agentOf(*a))
}
