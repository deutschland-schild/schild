// Package accesslocktest is what the tests of others need of the access locks
// (CODING_GUIDELINES.md, section 8), and internal/tools/sitepages for the pages it shows on the
// website. TEST ONLY.
package accesslocktest

import (
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/accesslock/impl"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/impl/access_page"
)

// AccessLockState holds the protections in force, and outlives a reload.
type AccessLockState = impl.AccessLockState

// NewAccessLockState has no protection yet.
func NewAccessLockState() *AccessLockState {
	return impl.NewAccessLockState()
}

// NewPersistentAccessLockState is what schild.db holds, with a new session key and no protection.
func NewPersistentAccessLockState() *impl.PersistentAccessLockState {
	return impl.NewPersistentAccessLockState()
}

// WrongPasswordLimit is how many wrong passwords lock an address out.
const WrongPasswordLimit = impl.WrongPasswordLimit

// LoginResultOK counts a login with the right password.
const LoginResultOK = impl.LoginResultOK

// LoginResultWrong counts a login with a wrong password.
const LoginResultWrong = impl.LoginResultWrong

// LoginResultLockedOut counts a login that was refused after too many wrong passwords.
const LoginResultLockedOut = impl.LoginResultLockedOut

// AccessLoginPath takes the password of a locked website.
const AccessLoginPath = access_page.LoginPath

// AccessDecision says whether a request passes, and why not.
type AccessDecision = access_page.AccessDecision

// WriteAccessPage answers a request that does not pass.
func WriteAccessPage(w http.ResponseWriter, r *http.Request, decision AccessDecision, note string, now time.Time) {
	access_page.WriteAccessPage(w, r, decision, note, now)
}
