package accesslock

import (
	"net/http"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Guard answers a request to a locked website (FEAT-09): the login form at
// LoginPath, or the maintenance, login or "Kein Zugriff" page. A request that
// passes loses the session cookie before the WAF and the app.
func (l *AccessLockState) Guard(r *http.Request, q modules.GuardRequest) *modules.GuardAnswer {
	// Maintenance mode first (FEAT-09): it closes the whole website, the login
	// form included, for everyone outside the own networks.
	if v, stopped := l.CheckMaintenance(r, q.Website, q.Client, q.Own); stopped {
		return withPage(v, q)
	}
	if r.URL.Path == LoginPath {
		// The login reads its small form itself (at most 4 KiB).
		return &modules.GuardAnswer{Source: "access:login", Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
			return l.Login(w, r, q.Website, q.Client, q.Own, q.Time)
		}}
	}
	v, ok := l.Check(r, q.Website, q.Client, q.Own, q.Time)
	if !ok {
		return nil
	}
	if v.Answer == access.AnswerPass {
		if v.Entry.Protection.Password {
			StripCookie(r)
		}
		return nil
	}
	return withPage(v, q)
}

func withPage(v Verdict, q modules.GuardRequest) *modules.GuardAnswer {
	return &modules.GuardAnswer{Source: "access:" + v.Answer, Write: func(w http.ResponseWriter, r *http.Request) int {
		Write(w, r, v, "", q.Time)
		return v.Status
	}}
}

var _ modules.Guard = (*AccessLockState)(nil)
