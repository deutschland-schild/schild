package for_dashboard_api

import (
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

type AllowlistEntry struct {
	ID        string   `json:"id"`
	IP        string   `json:"ip,omitempty"`
	CIDR      string   `json:"cidr,omitempty"`
	Host      string   `json:"host,omitempty"`
	Resolved  []string `json:"resolved,omitempty"`
	Label     string   `json:"label"`
	Level     string   `json:"level"`
	Expires   string   `json:"expires"`
	Expired   bool     `json:"expired"`
	CreatedAt string   `json:"created_at"`
	Source    string   `json:"source"`
}

type AllowlistPage struct {
	Items      []AllowlistEntry `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

type allowlistInput struct {
	IP            string `json:"ip"`
	CIDR          string `json:"cidr"`
	Host          string `json:"host"`
	Label         string `json:"label"`
	Level         string `json:"level"`
	TTL           string `json:"ttl"`
	ConfirmBypass bool   `json:"confirm_bypass"`
}

type MyIP struct {
	IP          string `json:"ip"`
	Attribution string `json:"attribution"`
	Allowlisted bool   `json:"allowlisted"`
}

// allowMineRequest allowlists the address of the caller.
type allowMineRequest struct {
	Label string `json:"label"`
	TTL   string `json:"ttl"`
}

type allowlistEndpoints struct {
	operatorEntries allowlist.OperatorEntries
	log             *slog.Logger
}

// Endpoints log the errors that are not the caller's.
func Endpoints(operatorEntries allowlist.OperatorEntries, log *slog.Logger) []dashboard.Endpoint {
	e := &allowlistEndpoints{operatorEntries: operatorEntries, log: log}
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Handler: e.list},
		{Method: "POST", Path: "/allowlist", Operation: "addAllowlistEntry", Handler: e.add},
		{Method: "GET", Path: "/allowlist/mine", Operation: "getMyIP", Handler: e.getMyIP},
		{Method: "POST", Path: "/allowlist/mine", Operation: "allowMyIP", Handler: e.allowMyIP},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "deleteAllowlistEntry", Handler: e.remove},
	}
}

func (e *allowlistEndpoints) list(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	query := r.URL.Query()
	var errs []dashboard.FieldError
	limit := 50
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			errs = append(errs, dashboard.FieldError{Pointer: "#/query/limit", Detail: "1 bis 500"})
		}
		limit = n
	}
	offset := 0
	if cursor := query.Get("cursor"); cursor != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(cursor, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(cursor, "o") {
			errs = append(errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		offset = n
	}
	if len(errs) > 0 {
		dashboard.Invalid(w, "Einige Filter sind ungültig.", errs...)
		return
	}
	now := time.Now().UTC()
	all := e.operatorEntries.EntriesInForce(now)
	page := AllowlistPage{Items: []AllowlistEntry{}}
	if offset < len(all) {
		end := min(offset+limit, len(all))
		for _, entry := range all[offset:end] {
			page.Items = append(page.Items, entryOf(entry))
		}
		if end < len(all) {
			cursor := "o" + strconv.Itoa(end)
			page.NextCursor = &cursor
		}
	}
	dashboard.WriteJSON(w, http.StatusOK, page)
}

func (e *allowlistEndpoints) add(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var in allowlistInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	entry, errs := allowlist.ValidateAllowlistEntry(allowlist.RequestedAllowlistEntry{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: in.Level, TTL: in.TTL}, time.Now().UTC())
	if in.Level == allowlist.AllowBypassWAF && !in.ConfirmBypass {
		if errs == nil {
			errs = map[string]string{}
		}
		errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
	}
	e.store(w, r, entry, errs)
}

func (e *allowlistEndpoints) getMyIP(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	level, _ := e.operatorEntries.Allowed(c.IP, "", time.Now().UTC())
	dashboard.WriteJSON(w, http.StatusOK, MyIP{IP: c.IP.String(), Attribution: c.Attribution, Allowlisted: level != ""})
}

func (e *allowlistEndpoints) allowMyIP(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in allowMineRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if in.TTL == "" {
		in.TTL = "7d"
	}
	entry, errs := allowlist.ValidateAllowlistEntry(allowlist.RequestedAllowlistEntry{IP: c.IP.String(), Label: in.Label, Level: allowlist.AllowNoBlock, TTL: in.TTL}, time.Now().UTC())
	if len(errs) > 0 {
		delete(errs, "ip")
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	e.store(w, r, entry, nil)
}

// store answers with errs, or stores entry and answers with it.
func (e *allowlistEndpoints) store(w http.ResponseWriter, r *http.Request, entry *store.AllowEntry, errs map[string]string) {
	if len(errs) > 0 {
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	entry.Source = "dashboard"
	if err := e.operatorEntries.AddEntry(r.Context(), entry); err != nil {
		dashboard.Internal(w, e.log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusCreated, entryOf(allowlist.EntryInForce{AllowEntry: *entry}))
}

func (e *allowlistEndpoints) remove(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	err := e.operatorEntries.RemoveEntry(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, allowlist.ErrEntryOfConfig):
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Dieser Eintrag steht in der Konfiguration. Ändere ihn dort.", nil)
	case errors.Is(err, store.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Eintrag gibt es nicht.", nil)
	case err != nil:
		dashboard.Internal(w, e.log, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func entryOf(e allowlist.EntryInForce) AllowlistEntry {
	view := AllowlistEntry{ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label, Level: e.Level, Expires: e.Expires,
		Expired: e.Expired, CreatedAt: e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), Source: e.Source}
	if view.Expires == "" {
		view.Expires = "never"
	}
	for _, address := range e.Resolved {
		view.Resolved = append(view.Resolved, address.String())
	}
	return view
}

func fieldErrors(errs map[string]string) []dashboard.FieldError {
	var fields []dashboard.FieldError
	for field, detail := range errs {
		fields = append(fields, dashboard.FieldError{Pointer: "/" + field, Detail: detail})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].Pointer < fields[j].Pointer })
	return fields
}
