package internal

import (
	"cmp"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

type AllowlistEntry struct {
	ID        string       `json:"id"`
	IP        string       `json:"ip,omitempty"`
	CIDR      string       `json:"cidr,omitempty"`
	Host      string       `json:"host,omitempty"`
	Resolved  []string     `json:"resolved,omitempty"`
	Label     string       `json:"label"`
	Level     allow.Level  `json:"level"`
	Quiet     bool         `json:"quiet,omitempty"`
	Expires   allow.Expiry `json:"expires"`
	Expired   bool         `json:"expired"`
	CreatedAt string       `json:"created_at"`
	Source    author.Kind  `json:"source"`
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
	Quiet         bool   `json:"quiet"`
	TTL           string `json:"ttl"`
	ConfirmBypass bool   `json:"confirm_bypass"`
}

type allowlistPatch struct {
	IP            *string `json:"ip"`
	CIDR          *string `json:"cidr"`
	Host          *string `json:"host"`
	Label         *string `json:"label"`
	Level         *string `json:"level"`
	Quiet         *bool   `json:"quiet"`
	TTL           *string `json:"ttl"`
	ConfirmBypass bool    `json:"confirm_bypass"`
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

// DashboardEndpoints log the errors that are not the caller's.
func (s *AllowlistService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/allowlist", Operation: "listAllowlist", Handler: s.listForDashboard},
		{Method: "POST", Path: "/allowlist", Operation: "addAllowlistEntry", Handler: s.addForDashboard},
		{Method: "GET", Path: "/allowlist/mine", Operation: "getMyIP", Handler: s.getMyIP},
		{Method: "POST", Path: "/allowlist/mine", Operation: "allowMyIP", Handler: s.allowMyIP},
		{Method: "PATCH", Path: "/allowlist/{id}", Operation: "updateAllowlistEntry", Handler: s.updateForDashboard},
		{Method: "DELETE", Path: "/allowlist/{id}", Operation: "deleteAllowlistEntry", Handler: s.removeForDashboard},
	}
}

func (s *AllowlistService) listForDashboard(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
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
	all := s.EntriesInForce(now)
	page := AllowlistPage{Items: []AllowlistEntry{}}
	if offset < len(all) {
		end := min(offset+limit, len(all))
		for _, entry := range all[offset:end] {
			page.Items = append(page.Items, dashboardEntryOf(entry))
		}
		if end < len(all) {
			cursor := "o" + strconv.Itoa(end)
			page.NextCursor = &cursor
		}
	}
	dashboard.WriteJSON(w, http.StatusOK, page)
}

func (s *AllowlistService) addForDashboard(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var in allowlistInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	ttl, notOne := allow.ParseTTL(cmp.Or(in.TTL, "never"))
	level, _ := allow.ParseLevel(in.Level) // Validate names the field
	entry, errs := RequestedAllowlistEntry{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: level, Quiet: in.Quiet, TTL: ttl}.Validate(time.Now().UTC())
	if errs == nil {
		errs = map[string]string{}
	}
	if notOne != nil {
		errs["ttl"] = notOne.Error()
	}
	if level == allow.BypassWAF && !in.ConfirmBypass {
		errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
	}
	s.storeForDashboard(w, r, entry, errs)
}

func (s *AllowlistService) getMyIP(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	level := s.Lookup(c.IP, "", time.Now().UTC()).Level
	dashboard.WriteJSON(w, http.StatusOK, MyIP{IP: c.IP.String(), Attribution: c.Attribution, Allowlisted: !level.IsZero()})
}

func (s *AllowlistService) allowMyIP(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in allowMineRequest
	if !dashboard.Decode(w, r, &in) {
		return
	}
	ttl, notOne := allow.ParseTTL(cmp.Or(in.TTL, "7d"))
	entry, errs := RequestedAllowlistEntry{IP: c.IP.String(), Label: in.Label, Level: allow.NoBlock, TTL: ttl}.Validate(time.Now().UTC())
	if errs == nil {
		errs = map[string]string{}
	}
	if notOne != nil {
		errs["ttl"] = notOne.Error()
	}
	if len(errs) > 0 {
		delete(errs, "ip")
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	s.storeForDashboard(w, r, entry, nil)
}

// storeForDashboard answers with errs, or stores entry and answers with it.
func (s *AllowlistService) storeForDashboard(w http.ResponseWriter, r *http.Request, entry *store.AllowEntry, errs map[string]string) {
	if len(errs) > 0 {
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
		return
	}
	entry.Source = author.Dashboard
	if err := s.AddEntry(r.Context(), entry); err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusCreated, dashboardEntryOf(EntryInForce{AllowEntry: *entry}))
}

func (s *AllowlistService) updateForDashboard(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var in allowlistPatch
	if !dashboard.Decode(w, r, &in) {
		return
	}
	updated, errs, err := s.UpdateEntry(r.Context(), r.PathValue("id"), func(existing store.AllowEntry, now time.Time) (*store.AllowEntry, map[string]string) {
		ip, cidr, host := existing.IP, existing.CIDR, existing.Host
		if in.IP != nil || in.CIDR != nil || in.Host != nil {
			ip, cidr, host = derefString(in.IP), derefString(in.CIDR), derefString(in.Host)
		}
		label := existing.Label
		if in.Label != nil {
			label = *in.Label
		}
		level := existing.Level
		if in.Level != nil {
			level, _ = allow.ParseLevel(*in.Level) // Validate names the field
		}
		quiet := existing.Quiet
		if in.Quiet != nil {
			quiet = *in.Quiet
		} else if level != allow.BypassWAF {
			quiet = false
		}
		ttl := allow.Unlimited
		var notOne error
		if in.TTL != nil {
			ttl, notOne = allow.ParseTTL(*in.TTL)
		}
		entry, errs := RequestedAllowlistEntry{IP: ip, CIDR: cidr, Host: host, Label: label, Level: level, Quiet: quiet, TTL: ttl}.Validate(now)
		if errs == nil {
			errs = map[string]string{}
		}
		if notOne != nil {
			errs["ttl"] = notOne.Error()
		}
		if level == allow.BypassWAF && existing.Level != allow.BypassWAF && !in.ConfirmBypass {
			errs["confirm_bypass"] = "Bestätige, dass die Prüfung für diesen Absender ganz entfällt."
		}
		if len(errs) > 0 {
			return nil, errs
		}
		if in.TTL == nil {
			entry.Expires = existing.Expires
		}
		return entry, nil
	})
	switch {
	case errors.Is(err, errEntryOfConfig):
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Dieser Eintrag steht in der Konfiguration. Ändere ihn dort.", nil)
	case errors.Is(err, store.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Eintrag gibt es nicht.", nil)
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
	case len(errs) > 0:
		dashboard.Invalid(w, "Bitte prüf die markierten Felder.", fieldErrors(errs)...)
	default:
		now := time.Now().UTC()
		view := EntryInForce{AllowEntry: *updated, Expired: updated.Expires.Passed(now)}
		for _, e := range s.EntriesInForce(now) {
			if e.ID == updated.ID {
				view = e
				break
			}
		}
		dashboard.WriteJSON(w, http.StatusOK, dashboardEntryOf(view))
	}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *AllowlistService) removeForDashboard(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	err := s.RemoveEntry(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, errEntryOfConfig):
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Dieser Eintrag steht in der Konfiguration. Ändere ihn dort.", nil)
	case errors.Is(err, store.ErrNotFound):
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Diesen Eintrag gibt es nicht.", nil)
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func dashboardEntryOf(e EntryInForce) AllowlistEntry {
	view := AllowlistEntry{ID: e.ID, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label, Level: e.Level, Quiet: e.Quiet, Expires: e.Expires,
		Expired: e.Expired, CreatedAt: e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), Source: e.Source}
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
