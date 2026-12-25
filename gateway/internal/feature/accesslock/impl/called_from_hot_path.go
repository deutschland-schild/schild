package impl

import (
	"net/http"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl/access_page"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// AnswerLockedWebsite answers a request to a locked website (FEAT-09): the login form at
// access_page.LoginPath, or the maintenance, login or "Kein Zugriff" page. A request that
// passes loses the session cookie before the WAF and the app.
func (l *AccessLockState) AnswerLockedWebsite(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	// Maintenance mode first (FEAT-09): it closes the whole website, the login
	// form included, for everyone outside the own networks.
	if decision, stopped := l.decideMaintenance(r, facts); stopped {
		return answerWithPage(decision, facts.Start)
	}
	if r.URL.Path == access_page.LoginPath {
		return l.answerWithLogin(facts)
	}
	decision, ok := l.decide(r, facts)
	if !ok {
		return hot_path.StageResult{}
	}
	if decision.Answer == access.AnswerPass {
		if decision.Stored.Protection.Password {
			stripSessionCookie(r)
		}
		return hot_path.StageResult{}
	}
	return answerWithPage(decision, facts.Start)
}

// decideMaintenance decides r against the maintenance mode of its website (FEAT-09).
// stopped is true when the website is in maintenance and the client is not
// from an own network: the answer is the maintenance page. It comes before
// the login form and the protection of the website.
func (l *AccessLockState) decideMaintenance(r *http.Request, facts hot_path.RequestFacts) (decision access_page.AccessDecision, stopped bool) {
	maintenance := l.MaintenanceOf(facts.Website)
	if maintenance == nil {
		return access_page.AccessDecision{}, false
	}
	stored := &accesslock.StoredAccessProtection{Protection: maintenance.AsProtection(facts.Website)}
	in := access.Input{Protection: stored.Protection, Client: facts.Client, Allowlisted: facts.FromOwnAddress(), Session: access.SessionNone}
	for _, path := range requestPaths(r) {
		in.Path = path
		if result := access.Decide(in); result.Answer != access.AnswerPass {
			return access_page.AccessDecision{Result: result, Stored: stored}, true
		}
	}
	return access_page.AccessDecision{}, false
}

// decide decides r for its website. ok is false when the website has no
// protection. A request passes only when every spelling of its path
// passes (the path as received and the path Caddy hands on, which differ
// after a rewrite).
func (l *AccessLockState) decide(r *http.Request, facts hot_path.RequestFacts) (access_page.AccessDecision, bool) {
	stored := l.Lookup(facts.Website)
	if stored == nil {
		return access_page.AccessDecision{}, false
	}
	session := access.SessionNone
	if stored.Protection.Password {
		if c, err := r.Cookie(access.CookieName); err == nil {
			session = access.VerifySession(l.SessionKey(), c.Value, facts.Website, stored.Epoch, facts.Start)
		}
	}
	in := access.Input{Protection: stored.Protection, Client: facts.Client, Allowlisted: facts.FromOwnAddress(), Session: session}
	var first access.Result
	for i, path := range requestPaths(r) {
		in.Path = path
		result := access.Decide(in)
		if result.Answer != access.AnswerPass {
			return access_page.AccessDecision{Result: result, Stored: stored}, true
		}
		if i == 0 {
			first = result
		}
	}
	return access_page.AccessDecision{Result: first, Stored: stored}, true
}

// answerWithLogin is a function of its own because Write holds facts: inside AnswerLockedWebsite, every
// request would allocate them.
func (l *AccessLockState) answerWithLogin(facts hot_path.RequestFacts) hot_path.StageResult {
	// The login reads its small form itself (at most 4 KiB).
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{decisions.NewSource("access", "login")}, Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
		return l.answerLogin(w, r, facts)
	}}
}

func answerWithPage(decision access_page.AccessDecision, now time.Time) hot_path.StageResult {
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{decisions.NewSource("access", decision.Answer)}, Write: func(w http.ResponseWriter, r *http.Request) int {
		access_page.WriteAccessPage(w, r, decision, "", now)
		return decision.Status
	}}
}

// requestPaths returns the path as received (RequestURI) and the escaped
// path of r.URL when it differs.
func requestPaths(r *http.Request) []string {
	escaped := r.URL.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	raw := r.RequestURI
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") || raw == escaped {
		return []string{escaped}
	}
	return []string{raw, escaped}
}

// stripSessionCookie removes the session cookie from r before it goes to the app:
// the app has no use for it and should not log it.
func stripSessionCookie(r *http.Request) {
	lines := r.Header.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	found := false
	var keep []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			cookie := strings.TrimSpace(part)
			if cookie == "" {
				continue
			}
			if name, _, _ := strings.Cut(cookie, "="); name == access.CookieName {
				found = true
				continue
			}
			keep = append(keep, cookie)
		}
	}
	if !found {
		return
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}
