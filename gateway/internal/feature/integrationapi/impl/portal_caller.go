package impl

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// portalCaller is the verified caller of a call.
type portalCaller struct {
	key *portal_api_keys.Key
	// session is nil for a call with the portal key itself.
	session *contract.Claims
	op      operation
}

// asActor is who a rule exception names as its author.
func (c *portalCaller) asActor() ruleset.Actor {
	return ruleset.Actor{Kind: author.Integration, TokenID: c.key.ID, Label: c.key.Label}
}

type callerContextKey struct{}

func callerOf(r *http.Request) *portalCaller {
	caller, _ := r.Context().Value(callerContextKey{}).(*portalCaller)
	return caller
}

// authenticate reads the bearer token of the Authorization header: a portal
// key or a session token. A token in the URL or in a cookie is never read.
func (s *IntegrationAPIService) authenticate(r *http.Request) (*portalCaller, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) > contract.MaxSessionToken {
		return nil, false
	}
	now := s.now()
	ctx := r.Context()
	if contract.ValidKey(token) {
		key, err := s.portalKeys.ByHash(ctx, contract.HashKey(token))
		if err != nil || !key.Active(now) {
			return nil, false
		}
		return &portalCaller{key: key}, true
	}
	if !strings.HasPrefix(token, contract.SessionPrefix) {
		return nil, false
	}
	unverified, err := contract.PeekSession(token)
	if err != nil {
		return nil, false
	}
	key, err := s.portalKeys.ByID(ctx, unverified.Key)
	if err != nil {
		return nil, false
	}
	session, err := contract.VerifySession(key.SigningKey(), token)
	if err != nil || !key.Active(now) {
		return nil, false
	}
	if now.Unix() >= session.Expires || now.Unix() < session.Issued-60 {
		return nil, false
	}
	// What the key allows for the website now is the ceiling of every
	// call, not only of the opening: rights taken from a website end the
	// sessions that hold them.
	if !s.sessionRightsHold(ctx, key, session) {
		return nil, false
	}
	// The website left the gateway: its session ends with it.
	if _, ok := s.websites().Website(session.Website); !ok {
		return nil, false
	}
	return &portalCaller{key: key, session: &session}, true
}

// sessionRightsHold checks the session against what its key allows for the
// website right now and against the list of ended sessions.
func (s *IntegrationAPIService) sessionRightsHold(ctx context.Context, key *portal_api_keys.Key, session contract.Claims) bool {
	rights := key.Rights(session.Website)
	for _, want := range session.Capabilities {
		if !slices.Contains(rights, want) {
			return false
		}
	}
	if session.Addresses == contract.AddressesFull && !slices.Contains(rights, contract.CapAddressesFull) {
		return false
	}
	ended, err := s.portalKeys.IsEnded(ctx, session.ID)
	return err == nil && !ended
}

// allowed checks the route's guard and the session's capabilities, and
// refuses the call in the audit log when they do not hold.
func (s *IntegrationAPIService) allowed(w http.ResponseWriter, r *http.Request, caller *portalCaller) bool {
	op := caller.op
	switch {
	case op.calledBy == byKey && caller.session != nil:
		writeProblem(w, http.StatusForbidden, "forbidden", "This operation is called with the portal key, not with a session.")
		return false
	case op.calledBy == bySession && caller.session == nil:
		writeProblem(w, http.StatusForbidden, "forbidden", "This operation is called with a session of one website (openSession), not with the portal key.")
		return false
	}
	if op.capability != "" && !slices.Contains(caller.session.Capabilities, op.capability) {
		s.noteRefusedCall(r, caller)
		writeProblem(w, http.StatusForbidden, contract.CodeCapability, "This session does not hold "+op.capability+". Open a session that names it; the portal key has to allow it for this website.")
		return false
	}
	if len(op.anyOf) > 0 && !hasAnyCapability(caller.session.Capabilities, op.anyOf) {
		s.noteRefusedCall(r, caller)
		writeProblem(w, http.StatusForbidden, contract.CodeCapability, "This session needs one of "+strings.Join(op.anyOf, ", ")+".")
		return false
	}
	return true
}

func hasAnyCapability(have, want []string) bool {
	for _, w := range want {
		if slices.Contains(have, w) {
			return true
		}
	}
	return false
}

// noteRefusedCall notes a call the API turned away in the audit log.
func (s *IntegrationAPIService) noteRefusedCall(r *http.Request, caller *portalCaller) {
	call := audit_log.RefusedCall{Action: "integration_api.call", Operation: audit_log.OperationThrough(author.Integration, "any"), Actor: audit_log.Actor{Kind: author.Integration}, Address: callerAddress(r)}
	if caller != nil && caller.key != nil {
		call.Actor = audit_log.Integration(caller.key.ID, caller.key.Label, "", "")
		if caller.op.write {
			if a := cmp.Or(caller.op.change, auditActionOfWrite[caller.op.id]); a != "" {
				call.Action, call.Operation = a, audit_log.OperationThrough(author.Integration, caller.op.id)
			}
		}
	}
	s.auditLog.Refused(call)
}

func callerAddress(r *http.Request) string {
	p, _ := clientip.Peer(r.RemoteAddr)
	if !p.IsValid() {
		return ""
	}
	return p.String()
}
