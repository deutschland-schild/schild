package impl

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

type query struct {
	r    *http.Request
	errs []dashboard.FieldError
}

func (q *query) str(name string, max int, re *regexp.Regexp) string {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return ""
	}
	if len(v) > max || (re != nil && !re.MatchString(v)) {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/" + name, Detail: "ungültiger Wert"})
		return ""
	}
	return v
}

func (q *query) incident(name string) decisions.Incident {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return decisions.Incident{}
	}
	incident, err := decisions.ParseIncident(v)
	if err != nil {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/" + name, Detail: "ungültiger Wert"})
	}
	return incident
}

func (q *query) enum(name string, allowed ...string) string {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return ""
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/" + name, Detail: "erlaubt: " + strings.Join(allowed, ", ")})
	return ""
}

// enumOf is enum for a value with a type of its own.
func enumOf[T fmt.Stringer](q *query, name string, vocabulary []T) (value T) {
	names := make([]string, len(vocabulary))
	for i, v := range vocabulary {
		names[i] = v.String()
	}
	if i := slices.Index(names, q.enum(name, names...)); i >= 0 {
		return vocabulary[i]
	}
	return value
}

func (q *query) time(name string) time.Time {
	v := q.r.URL.Query().Get(name)
	if v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || !timePattern.MatchString(v) {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/" + name, Detail: "Zeit im Format 2026-10-26T12:00:00Z"})
	}
	return t
}

func (q *query) limit() int {
	v := q.r.URL.Query().Get("limit")
	if v == "" {
		return 50
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 500 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/limit", Detail: "1 bis 500"})
		return 50
	}
	return n
}

func (q *query) cursor() int64 {
	v := q.r.URL.Query().Get("cursor")
	if len(v) > 256 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		return 0
	}
	n, err := stored_events.ParseCursor(v)
	if err != nil {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
	}
	return n
}

func (q *query) failed(w http.ResponseWriter) bool {
	if len(q.errs) == 0 {
		return false
	}
	invalid(w, "Einige Filter sind ungültig.", q.errs...)
	return true
}

var timePattern = regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

func nextCursor(n int64) *string {
	if n == 0 {
		return nil
	}
	c := stored_events.FormatCursor(n)
	return &c
}

var (
	eventTypePattern = regexp.MustCompile(`^schild\.[a-z]+\.[a-z_]+\.v1$`)
	countryPattern   = regexp.MustCompile(`^[A-Z]{2}$`)
	uuidPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

var outcomes = []string{decide.Passed, decide.Logged, decide.Blocked, decide.WouldBlock}

func (q *query) eventFilter() stored_events.EventFilter {
	f := stored_events.EventFilter{
		Type: q.str("type", 64, eventTypePattern), IP: q.str("ip", 64, nil), Country: q.str("country", 2, countryPattern),
		Path: q.str("path", 512, nil), Rule: q.str("rule", 32, nil), Outcome: q.enum("outcome", outcomes...),
		Session: q.str("session", 40, nil), Q: q.str("q", 200, nil),
	}
	if v := q.r.URL.Query().Get("asn"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/asn", Detail: "Zahl ab 0"})
		} else {
			a := uint32(n)
			f.ASN = &a
		}
	}
	if f.IP != "" {
		if strings.Contains(f.IP, "/") {
			if _, err := netip.ParsePrefix(f.IP); err != nil {
				q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/ip", Detail: "IP-Adresse oder Bereich"})
			}
		} else if _, err := netip.ParseAddr(f.IP); err != nil {
			q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/ip", Detail: "IP-Adresse oder Bereich"})
		}
	}
	return f
}

var methodPattern = regexp.MustCompile(`^[A-Z]{1,16}$`)

// breakdownFilters reads the listEvents filters a breakdown row links to
// (FEAT-04 amendment 2026-10-29): net_class, method (OTHER = every method
// outside the method breakdown) and ua_class (the monitoring
// classification of the stored user agent, request events only).
func (q *query) breakdownFilters(f *stored_events.EventFilter, uaClass func(ua string) string) {
	f.NetClass = enumOf(q, "net_class", netclass.Classes)
	if m := q.str("method", 16, methodPattern); m == "OTHER" {
		f.OtherMethods = reqring.Methods[:len(reqring.Methods)-1] // without OTHER itself
	} else {
		f.Method = m
	}
	if c := q.enum("ua_class", cm.UAClasses...); c != "" {
		f.Match = func(e *stored_events.EventRow) bool { return e.Method != "" && uaClass(e.UA) == c }
	}
}
