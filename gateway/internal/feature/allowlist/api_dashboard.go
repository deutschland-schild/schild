package allowlist

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

var _ dashboard.HasRoutes = (*Service)(nil)

// DashboardRoutes are the operations of the allowlist in the dashboard API.
func (s *Service) DashboardRoutes() []dashboard.Route {
	return []dashboard.Route{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Handler: s.dashboardList},
		{Method: "POST", Path: "/allowlist", Operation: "addAllowlistEntry", Handler: s.dashboardAdd},
		{Method: "GET", Path: "/allowlist/mine", Operation: "getMyIP", Handler: s.dashboardMine},
		{Method: "POST", Path: "/allowlist/mine", Operation: "allowMyIP", Handler: s.dashboardAllowMine},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "deleteAllowlistEntry", Handler: s.dashboardDelete},
	}
}

// AllowlistEntry is one entry.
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

// AllowlistPage is a page of entries.
type AllowlistPage struct {
	Items      []AllowlistEntry `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// AllowlistInput adds an entry.
type AllowlistInput struct {
	IP            string `json:"ip"`
	CIDR          string `json:"cidr"`
	Host          string `json:"host"`
	Label         string `json:"label"`
	Level         string `json:"level"`
	TTL           string `json:"ttl"`
	ConfirmBypass bool   `json:"confirm_bypass"`
}

// MyIP is the caller's address.
type MyIP struct {
	IP          string `json:"ip"`
	Attribution string `json:"attribution"`
	Allowlisted bool   `json:"allowlisted"`
}

// AllowMineRequest allowlists the caller.
type AllowMineRequest struct {
	Label string `json:"label"`
	TTL   string `json:"ttl"`
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func view(e *Entry, now time.Time) AllowlistEntry {
	v := AllowlistEntry{ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label, Level: e.Level, Expires: e.Expires,
		Expired: e.Expired(now), CreatedAt: ts(e.CreatedAt), Source: e.Source}
	if v.Expires == "" {
		v.Expires = "never"
	}
	for _, a := range e.Resolved {
		v.Resolved = append(v.Resolved, a.String())
	}
	return v
}

func (s *Service) dashboardList(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	q := r.URL.Query()
	var errs []dashboard.FieldError
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			errs = append(errs, dashboard.FieldError{Pointer: "#/query/limit", Detail: "1 bis 500"})
		}
		limit = n
	}
	off := 0
	if c := q.Get("cursor"); c != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(c, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(c, "o") {
			errs = append(errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		}
		off = n
	}
	if len(errs) > 0 {
		dashboard.Invalid(w, "Einige Filter sind ungültig.", errs...)
		return
	}
	now := time.Now().UTC()
	all := s.Entries()
	page := AllowlistPage{Items: []AllowlistEntry{}}
	if off < len(all) {
		end := min(off+limit, len(all))
		for _, e := range all[off:end] {
			page.Items = append(page.Items, view(e, now))
		}
		if end < len(all) {
			c := "o" + strconv.Itoa(end)
			page.NextCursor = &c
		}
	}
	dashboard.WriteJSON(w, http.StatusOK, page)
}

func fieldErrors(m map[string]string) []dashboard.FieldError {
	var out []dashboard.FieldError
	for k, v := range m {
		out = append(out, dashboard.FieldError{Pointer: "/" + k, Detail: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pointer < out[j].Pointer })
	return out
}

func (s *Service) dashboardAdd(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var in AllowlistInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	e, errs := Validate(Input{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: in.Level, TTL: in.TTL}, time.Now().UTC())
	if in.Level == modules.AllowBypassWAF && !in.ConfirmBypass {
		if errs == nil {
			errs = map[string]string{}
		}
		errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
	}
	s.dashboardStore(w, r, e, errs)
}

func (s *Service) dashboardMine(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	level, _ := s.Allowed(c.IP, "", time.Now().UTC())
	dashboard.WriteJSON(w, http.StatusOK, MyIP{IP: c.IP.String(), Attribution: c.Attribution, Allowlisted: level != ""})
}

func (s *Service) dashboardAllowMine(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in AllowMineRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if in.TTL == "" {
		in.TTL = "7d"
	}
	e, errs := Validate(Input{IP: c.IP.String(), Label: in.Label, Level: modules.AllowNoBlock, TTL: in.TTL}, time.Now().UTC())
	if len(errs) > 0 {
		delete(errs, "ip")
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	s.dashboardStore(w, r, e, nil)
}

// dashboardStore answers with errs, or stores e with its audit entry in one
// transaction and puts it in force.
func (s *Service) dashboardStore(w http.ResponseWriter, r *http.Request, e *store.AllowEntry, errs map[string]string) {
	if len(errs) > 0 {
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	e.Source = "dashboard"
	err := s.core.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.core.Store.AddAllow(ctx, e); err != nil {
			return err
		}
		if o, ok := auditlog.OriginOf(ctx); ok {
			en := o.Entry("allowlist.add")
			en.Subject, en.After = e.ID, e.AuditState()
			rec.Add(en)
		}
		return nil
	})
	if err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	s.dashboardReload(r.Context())
	dashboard.WriteJSON(w, http.StatusCreated, view(&Entry{AllowEntry: *e}, time.Now().UTC()))
}

func (s *Service) dashboardDelete(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "cfg-") {
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Dieser Eintrag steht in schild.yaml. Ändere ihn dort.", nil)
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
		if o, ok := auditlog.OriginOf(ctx); ok {
			en := o.Entry("allowlist.remove")
			en.Subject, en.Before = id, old.AuditState()
			rec.Add(en)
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

func (s *Service) dashboardReload(ctx context.Context) {
	if err := s.Reload(ctx); err != nil {
		s.core.Log.Error("reload allowlist", "err", err)
	}
}
