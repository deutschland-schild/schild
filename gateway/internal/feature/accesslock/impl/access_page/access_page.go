package access_page

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pagekit"
)

// LoginPath is answered by schild itself, below the prefix of the health
// checks; it never reaches the app or the WAF.
const LoginPath = "/.schild/access/login"

// AccessDecision says whether a request to a website passes, and why not.
type AccessDecision struct {
	access.Result
	Stored *accesslock.StoredAccessProtection
}

// accessPage is what the maintenance, login and "Kein Zugriff" page shows.
type accessPage struct {
	pageText
	Form                bool
	FormTitle, FormLead string
	Return, Note        string
}

type pageText struct {
	Title, Lead string
}

// accessLockedProblem is the answer for an API client (RFC 9457).
type accessLockedProblem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

// maintenanceRetryAfter is in seconds: search engines come back within the hour and keep
// the index.
const maintenanceRetryAfter = 3600

// German UI copy, du-form, calm. Never a vulnerability, never the word
// Schild; the page carries the mark only (pagekit).
var pageTexts = map[string]pageText{
	access.AnswerMaintenance: {Title: "Wir sind gleich wieder da.", Lead: "An dieser Website wird gerade gearbeitet. Schau bitte später noch einmal vorbei."},
	access.AnswerLogin:       {Title: "Anmeldung nötig", Lead: "Für diesen Bereich brauchst du ein Passwort. Du bekommst es von den Betreiber:innen dieser Website."},
	access.AnswerDenied:      {Title: "Kein Zugriff", Lead: "Dieser Bereich ist nur aus bestimmten Netzwerken erreichbar."},
}

// Notes under the form, and its texts.
const (
	NoteWrong     = "Das Passwort stimmt nicht."
	NoteLockedOut = "Zu viele Versuche. Versuch es in 15 Minuten noch einmal."
	NoteBusy      = "Gerade melden sich viele an. Versuch es bitte gleich noch einmal."
	formTitle     = "Mit Passwort weiter"
	formLeadSite  = "Wenn du ein Passwort für diese Website hast, meld dich hier an."
)

var pageTemplate = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>` + pagekit.CSS + `</style>
</head>
<body>
<main>
` + pagekit.Mark + `
<h1>{{.Title}}</h1>
<p>{{.Lead}}</p>
{{if .Form}}<form method="post" action="` + LoginPath + `"{{if .FormTitle}} class="below"{{end}}>
{{if .FormTitle}}<h2>{{.FormTitle}}</h2>
<p>{{.FormLead}}</p>
{{end}}<label for="password">Passwort</label>
<input id="password" name="password" type="password" autocomplete="current-password" required maxlength="128" autofocus>
<input type="hidden" name="return" value="{{.Return}}">
{{if .Note}}<p class="note" role="alert">{{.Note}}</p>
{{end}}<button type="submit">Anmelden</button>
</form>
{{end}}</main>
</body>
</html>
`))

// WriteAccessPage answers a request that does not pass: the page for a
// browser, problem details for an API client, 503 with Retry-After for the
// maintenance page. note is shown under the form (wrong password, lockout).
func WriteAccessPage(w http.ResponseWriter, r *http.Request, decision AccessDecision, note string, now time.Time) {
	WriteAccessPageWithStatus(w, r, decision, decision.Status, note, now)
}

// WriteAccessPageWithStatus is WriteAccessPage with another status than that of the decision.
func WriteAccessPageWithStatus(w http.ResponseWriter, r *http.Request, decision AccessDecision, status int, note string, now time.Time) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Referrer-Policy", "no-referrer")
	if decision.Answer == access.AnswerMaintenance {
		h.Set("Retry-After", strconv.Itoa(maintenanceRetryAfter))
	}
	text := pageTexts[decision.Answer]
	if decision.Answer == access.AnswerMaintenance && strings.TrimSpace(decision.Stored.Protection.Message) != "" {
		text.Lead = decision.Stored.Protection.Message
	}
	if blockpage.WantsJSON(r) {
		h.Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(accessLockedProblem{Type: "https://schild.invalid/problems/access_locked", Title: text.Title, Status: status, Detail: text.Lead, Code: "access_locked"})
		}
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	page := accessPage{pageText: text, Form: decision.LoginForm, Return: ReturnPath(r.URL.RequestURI()), Note: note}
	if decision.Answer == access.AnswerMaintenance {
		page.FormTitle, page.FormLead = formTitle, formLeadSite
	}
	_ = pageTemplate.Execute(w, page)
}

// ReturnPath keeps a same-origin path with its query; anything else is /.
// No control character either: a browser drops tabs and line breaks from a
// URL, so "/<TAB>/evil.example" would leave the origin as "//evil.example".
func ReturnPath(path string) string {
	if len(path) > 2048 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `/\`) ||
		strings.IndexFunc(path, unicode.IsControl) >= 0 || strings.HasPrefix(path, LoginPath) {
		return "/"
	}
	return path
}
