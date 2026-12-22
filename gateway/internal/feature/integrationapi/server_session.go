package integrationapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// ---------------------------------------------------------------- sessions

// SessionRequest is the body of openSession.
type SessionRequest struct {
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

func (s *Server) openSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	var req SessionRequest
	if !readBody(w, r, &req) {
		return
	}
	p, ok := sessionParamsOf(w, req)
	if !ok {
		return
	}
	if !s.sessionAllowed(w, r, c, p) {
		return
	}
	if !s.withinSessionRate(w, c) {
		return
	}
	now := s.now()
	// The session never outlives its key.
	exp := now.Add(time.Duration(p.ttl) * time.Second)
	if end := portal_api_keys.ParseTime(c.key.Expires); end.Before(exp) {
		exp = end
	}
	claims := contract.Claims{Key: c.key.ID, ID: contract.NewSessionID(), Website: p.website, Capabilities: p.caps, Actor: p.actor, Addresses: p.addresses, Issued: now.Unix(), Expires: exp.Unix()}
	tok, err := contract.SignSession(c.key.SigningKey(), claims)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "The session could not be signed.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, Session{Token: tok, Website: claims.Website, Capabilities: p.caps, Actor: claims.Actor, Addresses: p.addresses, ExpiresAt: ts(exp)})
}

// sessionParamsOf checks the body of openSession, applies the defaults of
// ttl_s and addresses and answers 400 on a field that does not fit.
func sessionParamsOf(w http.ResponseWriter, req SessionRequest) (sessionParams, bool) {
	caps, err := contract.CheckCapabilities(req.Capabilities)
	if err != nil {
		Problem(w, http.StatusBadRequest, "invalid", "capabilities: "+err.Error())
		return sessionParams{}, false
	}
	if slices.Contains(caps, contract.CapAddressesFull) {
		Problem(w, http.StatusBadRequest, "invalid", "capabilities: addresses:full is a right of the key, not of a session. Ask for full addresses with addresses: full.")
		return sessionParams{}, false
	}
	if !contract.ValidActor(req.Actor) {
		Problem(w, http.StatusBadRequest, "invalid", "actor: the portal's id of the person it acts for, 1 to 64 of A-Z a-z 0-9 . _ - (no name, no mail address).")
		return sessionParams{}, false
	}
	ttl := req.TTLS
	if ttl == 0 {
		ttl = contract.DefaultTTL
	}
	if ttl < contract.MinTTL || ttl > contract.MaxTTL {
		Problem(w, http.StatusBadRequest, "invalid", "ttl_s: 60 to 3600.")
		return sessionParams{}, false
	}
	addr := req.Addresses
	if addr == "" {
		addr = contract.AddressesNetwork
	}
	if addr != contract.AddressesNetwork && addr != contract.AddressesFull {
		Problem(w, http.StatusBadRequest, "invalid", "addresses: network or full.")
		return sessionParams{}, false
	}
	if req.Website == "" || len(req.Website) > 253 {
		Problem(w, http.StatusBadRequest, "invalid", "website: the id of a website of this portal key (listWebsites).")
		return sessionParams{}, false
	}
	return sessionParams{caps: caps, actor: req.Actor, ttl: ttl, addresses: addr, website: req.Website}, true
}

// sessionAllowed checks the website, its existence and the key's rights for
// it: the caller is refused the same way for an unknown website and for one
// it does not hold.
func (s *Server) sessionAllowed(w http.ResponseWriter, r *http.Request, c *caller, p sessionParams) bool {
	// A website the key does not hold and a website nobody knows answer
	// alike: the key learns nothing of the websites of others.
	refuse := func() bool {
		s.refused(r, c)
		Problem(w, http.StatusForbidden, contract.CodeCapability, "The portal key does not allow this website or one of these capabilities for it. Nothing is cut silently: ask for what the key allows (listWebsites).")
		return false
	}
	if !c.key.Covers(p.website) {
		return refuse()
	}
	if _, ok := s.Sites.View().Website(p.website); !ok {
		return refuse()
	}
	rights := c.key.Rights(p.website)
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
func (s *Server) withinSessionRate(w http.ResponseWriter, c *caller) bool {
	rel, retry := s.limits.admit("open:"+c.key.ID, s.cfg().SessionsPerMinute, 1<<30, s.now())
	if rel == nil {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		Problem(w, http.StatusTooManyRequests, "rate_limited", "This portal key opened too many sessions in a minute.")
		return false
	}
	rel()
	return true
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	writeJSON(w, Session{Website: c.Website, Capabilities: c.Capabilities, Actor: c.Actor, Addresses: c.Addresses, ExpiresAt: ts(time.Unix(c.Expires, 0))})
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	err := s.Keys.End(context.WithoutCancel(r.Context()), c.ID, time.Unix(c.Expires, 0), s.now())
	if errors.Is(err, portal_api_keys.ErrEndedFull) {
		w.Header().Set("Retry-After", "60")
		Problem(w, http.StatusTooManyRequests, "rate_limited", "Too many sessions were ended early within an hour; this one ends with its time.")
		return
	}
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "The session could not be ended; it ends with its time.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// KeyWebsite is one website of a portal key.
type KeyWebsite struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Capabilities []string `json:"capabilities"`
}

// KeyWebsites is the answer of listWebsites.
type KeyWebsites struct {
	Websites []KeyWebsite `json:"websites"`
	// Truncated: the key holds more websites than one answer lists.
	Truncated bool `json:"truncated"`
}

func (s *Server) listWebsites(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	out := KeyWebsites{Websites: []KeyWebsite{}}
	for _, ws := range s.Sites.View().Websites() {
		if !c.key.Covers(ws.ID) {
			continue
		}
		if len(out.Websites) == 1000 {
			out.Truncated = true
			break
		}
		out.Websites = append(out.Websites, KeyWebsite{ID: ws.ID, Label: text(ws.Label, 253), Capabilities: slices.Clone(c.key.Rights(ws.ID))})
	}
	writeJSON(w, out)
}
