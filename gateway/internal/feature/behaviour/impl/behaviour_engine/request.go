package behaviour_engine

import "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"

// The engine works on the types of its feature.
type (
	Request      = behaviour.ClientRequest
	Outcome      = behaviour.RequestOutcome
	Response     = behaviour.WebsiteResponse
	Form         = behaviour.LoginForm
	RateLimitHit = behaviour.RateLimitHit
)

// excepted: the operator released the client of r from src.
func excepted(r *Request, src string) bool {
	if r.Released == nil {
		return false
	}
	at := r.Received
	if at.IsZero() {
		at = r.Time
	}
	return r.Released.Has(r.IP, src, at)
}
