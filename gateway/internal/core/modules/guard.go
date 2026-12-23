package modules

import (
	"net/http"
)

// Guard is a module that can answer a request itself, before anything else
// looks at it: the access lock with its login form and its pages.
type Guard interface {
	// Guard returns how the module answers r, or nil when r goes on. It may
	// take from r what the website must not see.
	Guard(r *http.Request, q GuardRequest) *GuardAnswer
}
