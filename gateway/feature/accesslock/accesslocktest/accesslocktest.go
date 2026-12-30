// Package accesslocktest is what the tests of others need of the access locks
// (CODING_GUIDELINES.md, section 8), and internal/tools/sitepages for the pages it shows on the
// website. TEST ONLY.
package accesslocktest

import (
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
)

// AccessLockState holds the protections in force, and outlives a reload.
type AccessLockState = internal.AccessLockState

// NewAccessLockState has no protection yet.
func NewAccessLockState() *AccessLockState {
	return internal.NewAccessLockState()
}

// NewPersistentAccessLockState is what schild.db holds, with a new session key and no protection.
func NewPersistentAccessLockState() *internal.PersistentAccessLockState {
	return internal.NewPersistentAccessLockState()
}

// WrongPasswordLimit is how many wrong passwords lock an address out.
const WrongPasswordLimit = internal.WrongPasswordLimit

// LoginResultOK counts a login with the right password.
const LoginResultOK = internal.LoginResultOK

// LoginResultWrong counts a login with a wrong password.
const LoginResultWrong = internal.LoginResultWrong

// LoginResultLockedOut counts a login that was refused after too many wrong passwords.
const LoginResultLockedOut = internal.LoginResultLockedOut

// AccessLoginPath takes the password of a locked website.
const AccessLoginPath = access_page.LoginPath

// AccessDecision says whether a request passes, and why not.
type AccessDecision = access_page.AccessDecision

// StoredAccessProtection is the access lock of one website, and who set it.
type StoredAccessProtection = access_page.StoredAccessProtection

// WriteAccessPage answers a request that does not pass.
func WriteAccessPage(w http.ResponseWriter, r *http.Request, decision AccessDecision, note string, now time.Time) {
	access_page.WriteAccessPage(w, r, decision, note, now)
}
