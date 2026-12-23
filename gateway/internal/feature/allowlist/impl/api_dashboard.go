package impl

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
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

func (s *AllowlistService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Handler: s.dashboardList},
		{Method: "POST", Path: "/allowlist", Operation: "addAllowlistEntry", Handler: s.dashboardAdd},
		{Method: "GET", Path: "/allowlist/mine", Operation: "getMyIP", Handler: s.dashboardMine},
		{Method: "POST", Path: "/allowlist/mine", Operation: "allowMyIP", Handler: s.dashboardAllowMine},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "deleteAllowlistEntry", Handler: s.dashboardDelete},
	}
}

func (s *AllowlistService) dashboardList(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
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
	all := s.entries()
	page := AllowlistPage{Items: []AllowlistEntry{}}
	if offset < len(all) {
		end := min(offset+limit, len(all))
		for _, e := range all[offset:end] {
			page.Items = append(page.Items, dashboardEntry(e, now))
		}
		if end < len(all) {
			cursor := "o" + strconv.Itoa(end)
			page.NextCursor = &cursor
		}
	}
	dashboard.WriteJSON(w, http.StatusOK, page)
}

func (s *AllowlistService) dashboardAdd(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var in allowlistInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	e, errs := allowlist.ValidateAllowlistEntry(allowlist.RequestedAllowlistEntry{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: in.Level, TTL: in.TTL}, time.Now().UTC())
	if in.Level == allowlist.AllowBypassWAF && !in.ConfirmBypass {
		if errs == nil {
			errs = map[string]string{}
		}
		errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
	}
	s.dashboardStoreEntry(w, r, e, errs)
}

func (s *AllowlistService) dashboardMine(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	level, _ := s.Allowed(c.IP, "", time.Now().UTC())
	dashboard.WriteJSON(w, http.StatusOK, MyIP{IP: c.IP.String(), Attribution: c.Attribution, Allowlisted: level != ""})
}

func (s *AllowlistService) dashboardAllowMine(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in allowMineRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if in.TTL == "" {
		in.TTL = "7d"
	}
	e, errs := allowlist.ValidateAllowlistEntry(allowlist.RequestedAllowlistEntry{IP: c.IP.String(), Label: in.Label, Level: allowlist.AllowNoBlock, TTL: in.TTL}, time.Now().UTC())
	if len(errs) > 0 {
		delete(errs, "ip")
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", dashboardFieldErrors(errs)...)
		return
	}
	s.dashboardStoreEntry(w, r, e, nil)
}

// dashboardStoreEntry answers with errs, or stores e with its audit entry in one
// transaction and puts it in force.
func (s *AllowlistService) dashboardStoreEntry(w http.ResponseWriter, r *http.Request, e *store.AllowEntry, errs map[string]string) {
	if len(errs) > 0 {
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", dashboardFieldErrors(errs)...)
		return
	}
	e.Source = "dashboard"
	err := s.core.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.core.Store.AddAllow(ctx, e); err != nil {
			return err
		}
		if origin, ok := auditlog.OriginOf(ctx); ok {
			entry := origin.Entry("allowlist.add")
			entry.Subject, entry.After = e.ID, e.AuditState()
			rec.Add(entry)
		}
		return nil
	})
	if err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	s.dashboardReload(r.Context())
	dashboard.WriteJSON(w, http.StatusCreated, dashboardEntry(&CompiledAllowlistEntry{AllowEntry: *e}, time.Now().UTC()))
}

func (s *AllowlistService) dashboardDelete(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "cfg-") {
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Dieser Eintrag steht in der Konfiguration. Ändere ihn dort.", nil)
		return
	}
	err := s.core.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		old, err := s.core.Store.GetAllow(ctx, id)
		if err != nil {
			return err
		}
		if err := s.core.Store.DeleteAllow(ctx, id); err != nil {
			return err
		}
		if origin, ok := auditlog.OriginOf(ctx); ok {
			entry := origin.Entry("allowlist.remove")
			entry.Subject, entry.Before = id, old.AuditState()
			rec.Add(entry)
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Eintrag gibt es nicht.", nil)
		return
	}
	if err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	s.dashboardReload(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (s *AllowlistService) dashboardReload(ctx context.Context) {
	if err := s.Reload(ctx); err != nil {
		s.core.Log.Error("reload allowlist", "err", err)
	}
}

func dashboardEntry(e *CompiledAllowlistEntry, now time.Time) AllowlistEntry {
	view := AllowlistEntry{ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label, Level: e.Level, Expires: e.Expires,
		Expired: e.expired(now), CreatedAt: formatTime(e.CreatedAt), Source: e.Source}
	if view.Expires == "" {
		view.Expires = "never"
	}
	for _, address := range e.resolved {
		view.Resolved = append(view.Resolved, address.String())
	}
	return view
}

func dashboardFieldErrors(errs map[string]string) []dashboard.FieldError {
	var fields []dashboard.FieldError
	for field, detail := range errs {
		fields = append(fields, dashboard.FieldError{Pointer: "/" + field, Detail: detail})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].Pointer < fields[j].Pointer })
	return fields
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

var _ dashboard.ProvidesDashboardEndpoints = (*AllowlistService)(nil)
