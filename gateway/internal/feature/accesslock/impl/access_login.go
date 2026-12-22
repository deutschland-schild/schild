package impl

import (
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// LoginPath is answered by schild itself, below the prefix of the health
// checks; it never reaches the app or the WAF.
const LoginPath = "/.schild/access/login"

const maxFormBytes = 4 << 10

// formWait bounds the read of the login form. Only tests change it.
var formWait = 10 * time.Second

// Results of a login attempt (schild_access_logins_total{result}).
const (
	LoginResultOK        = "ok"
	LoginResultWrong     = "wrong"
	LoginResultLockedOut = "locked_out"
	loginResultBusy      = "busy"
)

// answerLogin answers a request to LoginPath at website and returns the status
// written. Only a POST of the form of a protection with a password logs in,
// and only from an address the protection allows (FEAT-09: a password from
// elsewhere would not let the client in, so it is not even checked);
// everything else goes back to the website. A wrong and an empty password
// cost the same hash.
func (l *AccessLockState) answerLogin(w http.ResponseWriter, r *http.Request, website string, client netip.Addr, allowlisted bool, now time.Time) int {
	stored := l.Lookup(website)
	if r.Method != http.MethodPost || stored == nil || !stored.Protection.Password || !stored.Protection.AddressAllowed(client, allowlisted) {
		return redirect(w, "/")
	}
	// The form is read before any limit of the gate on bodies: without an end
	// a client sending it a byte now and then would keep a running request, a
	// place the limit of open connections never takes back.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(formWait))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxFormBytes+1))
	if err != nil || len(body) > maxFormBytes {
		return redirect(w, "/")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return redirect(w, "/")
	}
	returnTo := returnPath(form.Get("return"))
	password := form.Get("password")
	// The page to show again on failure: the one of the return path.
	again := func(note string, status int) int {
		decision := AccessDecision{Stored: stored, Website: website}
		decision.Answer, decision.LoginForm = access.AnswerLogin, true
		if stored.Protection.Scope == access.ScopeSite {
			decision.Answer = access.AnswerMaintenance
		}
		if status == 0 {
			status = http.StatusForbidden
			if decision.Answer == access.AnswerMaintenance {
				status = http.StatusServiceUnavailable
			}
		}
		pageRequest := r.Clone(r.Context())
		pageRequest.URL, _ = url.Parse(returnTo)
		if pageRequest.URL == nil {
			pageRequest.URL = &url.URL{Path: "/"}
		}
		writePageWithStatus(w, pageRequest, decision, status, note, now)
		return status
	}
	key := limiterKey{website: website, prefix: loginPrefix(client)}
	if until, locked := l.wrongPasswords.lockedOut(key, now); locked {
		l.reportLoginResult(LoginResultLockedOut)
		w.Header().Set("Retry-After", strconv.Itoa(int(until.Sub(now).Seconds())+1))
		return again(noteLockedOut, http.StatusTooManyRequests)
	}
	if !l.acquireHashSlot() {
		l.reportLoginResult(loginResultBusy)
		w.Header().Set("Retry-After", "5")
		return again(noteBusy, http.StatusTooManyRequests)
	}
	correct := len(password) <= access.MaxPasswordLen && passhash.Check(stored.Hash, password)
	l.releaseHashSlot()
	if !correct {
		l.reportLoginResult(LoginResultWrong)
		if until, newly := l.wrongPasswords.fail(key, now); newly && l.onLockout != nil {
			l.onLockout(website, key.prefix, until)
		}
		return again(noteWrong, 0)
	}
	l.wrongPasswords.reset(key)
	l.reportLoginResult(LoginResultOK)
	if l.onLogin != nil {
		l.onLogin(website, key.prefix, now)
	}
	expires := now.Add(access.SessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name: access.CookieName, Value: access.SessionValue(l.current.Load().Key, website, stored.Epoch, expires),
		Path: "/", MaxAge: int(expires.Sub(now).Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return redirect(w, returnTo)
}

func (l *AccessLockState) reportLoginResult(result string) {
	if l.OnLoginResult != nil {
		l.OnLoginResult(result)
	}
}

func (l *AccessLockState) acquireHashSlot() bool {
	select {
	case l.hashSlots <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(l.hashWait)
	defer timer.Stop()
	select {
	case l.hashSlots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (l *AccessLockState) releaseHashSlot() { <-l.hashSlots }

func redirect(w http.ResponseWriter, to string) int {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
	return http.StatusSeeOther
}
