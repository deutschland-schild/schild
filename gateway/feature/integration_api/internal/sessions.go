package internal

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/internal/portal_api_keys"
)

// sessionRequest is the body of openSession.
type sessionRequest struct {
	Website      string   `json:"website"`
	Capabilities []string `json:"capabilities"`
	Actor        string   `json:"actor"`
	TTLS         int      `json:"ttl_s,omitempty"`
	Addresses    string   `json:"addresses,omitempty"`
}

// Session is the answer of openSession (with the token) and getSession.
type Session struct {
	Token        string   `json:"token,omitempty"`
	Website      string   `json:"website"`
	Capabilities []string `json:"capabilities"`
	Actor        string   `json:"actor"`
	Addresses    string   `json:"addresses"`
	ExpiresAt    string   `json:"expires_at"`
}

// sessionParams is the validated body of openSession with its defaults
// applied.
type sessionParams struct {
	caps      []string
	actor     string
	ttl       int
	addresses string
	website   string
}

func (s *IntegrationAPIService) openSession(w http.ResponseWriter, r *http.Request) {
	caller := callerOf(r)
	var req sessionRequest
	if !readBody(w, r, &req) {
		return
	}
	p, ok := sessionParamsOf(w, req)
	if !ok {
		return
	}
	if !s.sessionAllowed(w, r, caller, p) {
		return
	}
	if !s.withinSessionRate(w, caller) {
		return
	}
	now := s.now()
	// The session never outlives its key.
	exp := now.Add(time.Duration(p.ttl) * time.Second)
	if end := portal_api_keys.ParseTime(caller.key.Expires); end.Before(exp) {
		exp = end
	}
	claims := contract.Claims{Key: caller.key.ID, ID: contract.NewSessionID(), Website: p.website, Capabilities: p.caps, Actor: p.actor, Addresses: p.addresses, Issued: now.Unix(), Expires: exp.Unix()}
	tok, err := contract.SignSession(caller.key.SigningKey(), claims)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "The session could not be signed.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, Session{Token: tok, Website: claims.Website, Capabilities: p.caps, Actor: claims.Actor, Addresses: p.addresses, ExpiresAt: formatTime(exp)})
}

// sessionParamsOf checks the body of openSession, applies the defaults of
// ttl_s and addresses and answers 400 on a field that does not fit.
func sessionParamsOf(w http.ResponseWriter, req sessionRequest) (sessionParams, bool) {
	caps, err := contract.CheckCapabilities(req.Capabilities)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "capabilities: "+err.Error())
		return sessionParams{}, false
	}
	if slices.Contains(caps, contract.CapAddressesFull) {
		writeProblem(w, http.StatusBadRequest, "invalid", "capabilities: addresses:full is a right of the key, not of a session. Ask for full addresses with addresses: full.")
		return sessionParams{}, false
	}
	if !contract.ValidActor(req.Actor) {
		writeProblem(w, http.StatusBadRequest, "invalid", "actor: the portal's id of the person it acts for, 1 to 64 of A-Z a-z 0-9 . _ - (no name, no mail address).")
		return sessionParams{}, false
	}
	ttl := req.TTLS
	if ttl == 0 {
		ttl = contract.DefaultTTL
	}
	if ttl < contract.MinTTL || ttl > contract.MaxTTL {
		writeProblem(w, http.StatusBadRequest, "invalid", "ttl_s: 60 to 3600.")
		return sessionParams{}, false
	}
	addr := req.Addresses
	if addr == "" {
		addr = contract.AddressesNetwork
	}
	if addr != contract.AddressesNetwork && addr != contract.AddressesFull {
		writeProblem(w, http.StatusBadRequest, "invalid", "addresses: network or full.")
		return sessionParams{}, false
	}
	if req.Website == "" || len(req.Website) > 253 {
		writeProblem(w, http.StatusBadRequest, "invalid", "website: the id of a website of this portal key (listWebsites).")
		return sessionParams{}, false
	}
	return sessionParams{caps: caps, actor: req.Actor, ttl: ttl, addresses: addr, website: req.Website}, true
}

// sessionAllowed checks the website, its existence and the key's rights for
// it: the caller is refused the same way for an unknown website and for one
// it does not hold.
func (s *IntegrationAPIService) sessionAllowed(w http.ResponseWriter, r *http.Request, caller *portalCaller, p sessionParams) bool {
	// A website the key does not hold and a website nobody knows answer
	// alike: the key learns nothing of the websites of others.
	refuse := func() bool {
		s.noteRefusedCall(r, caller)
		writeProblem(w, http.StatusForbidden, contract.CodeCapability, "The portal key does not allow this website or one of these capabilities for it. Nothing is cut silently: ask for what the key allows (listWebsites).")
		return false
	}
	if !caller.key.Covers(p.website) {
		return refuse()
	}
	if _, ok := s.websites().Website(p.website); !ok {
		return refuse()
	}
	rights := caller.key.Rights(p.website)
	for _, want := range p.caps {
		if !slices.Contains(rights, want) {
			return refuse()
		}
	}
	if p.addresses == contract.AddressesFull && !slices.Contains(rights, contract.CapAddressesFull) {
		return refuse()
	}
	return true
}

// withinSessionRate bounds the sessions one portal key opens in a minute.
func (s *IntegrationAPIService) withinSessionRate(w http.ResponseWriter, caller *portalCaller) bool {
	release, retry := s.callLimits.admit("open:"+caller.key.ID, s.settings.SessionsPerMinutePerKey, 1<<30, s.now())
	if release == nil {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "This portal key opened too many sessions in a minute.")
		return false
	}
	release()
	return true
}

func (s *IntegrationAPIService) getSession(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	writeJSON(w, Session{Website: session.Website, Capabilities: session.Capabilities, Actor: session.Actor, Addresses: session.Addresses, ExpiresAt: formatTime(time.Unix(session.Expires, 0))})
}

func (s *IntegrationAPIService) endSession(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	err := s.portalKeys.End(context.WithoutCancel(r.Context()), session.ID, time.Unix(session.Expires, 0), s.now())
	if errors.Is(err, portal_api_keys.ErrEndedFull) {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many sessions were ended early within an hour; this one ends with its time.")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "The session could not be ended; it ends with its time.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
