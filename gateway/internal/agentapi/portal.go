package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/portalkeys"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

const integrationDataFromKey = "integration_data_from_v1"

// PortalKeyInfo is the public view of a portal key in the Agent API.
// It never includes the secret, hash, or session signing key.
type PortalKeyInfo struct {
	ID           string              `json:"id"`
	Label        string              `json:"label"`
	AllWebsites  bool                `json:"all_websites"`
	Websites     []string            `json:"websites"`
	Capabilities []string            `json:"capabilities"`
	PerWebsite   map[string][]string `json:"per_website"`
	CreatedAt    string              `json:"created_at"`
	ExpiresAt    string              `json:"expires_at"`
	Revoked      bool                `json:"revoked"`
}

// PortalKeyList is the answer of listAgentPortalKeys.
type PortalKeyList struct {
	Items []PortalKeyInfo `json:"items"`
}

func toPortalKeyInfo(k portalkeys.Key) PortalKeyInfo {
	ws := k.Websites
	if ws == nil {
		ws = []string{}
	}
	caps := k.Allow
	if caps == nil {
		caps = []string{}
	}
	pw := map[string][]string{}
	for site, list := range k.PerWebsite {
		pw[site] = list
	}
	return PortalKeyInfo{
		ID:           k.ID,
		Label:        k.Label,
		AllWebsites:  k.AllWebsites,
		Websites:     ws,
		Capabilities: caps,
		PerWebsite:   pw,
		CreatedAt:    k.Created,
		ExpiresAt:    k.Expires,
		Revoked:      k.Revoked != "",
	}
}

func (s *Server) portalScopeCheck(w http.ResponseWriter, r *http.Request) bool {
	ci, _ := r.Context().Value(ctxKey{}).(*callInfo)
	if ci == nil || ci.token == nil || ci.token.Scope != contractapi.ScopePortalWrite {
		Problem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "This token may not manage portal keys. Create one on the host: schild token add --scope portal:write --expires 90d --label NAME")
		return false
	}
	if s.PortalKeys == nil {
		Problem(w, http.StatusNotFound, "not_found", "Portal keys are not available on this gateway.")
		return false
	}
	return true
}

func (s *Server) listPortalKeys(w http.ResponseWriter, r *http.Request) {
	if !s.portalScopeCheck(w, r) {
		return
	}
	keys, err := s.PortalKeys.List(r.Context())
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not read portal keys.")
		return
	}
	out := PortalKeyList{Items: make([]PortalKeyInfo, 0, len(keys))}
	for _, k := range keys {
		out.Items = append(out.Items, toPortalKeyInfo(k))
	}
	writeJSON(w, out)
}

func (s *Server) setPortalKeyWebsite(w http.ResponseWriter, r *http.Request) {
	if !s.portalScopeCheck(w, r) {
		return
	}
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		Problem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	var req struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxWriteBody)).Decode(&req); err != nil {
		Problem(w, http.StatusBadRequest, "invalid", "Body must be JSON with capabilities.")
		return
	}
	caps, err := integration.CheckCapabilities(req.Capabilities)
	if err != nil {
		Problem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	var updated *portalkeys.Key
	var before, after map[string]any
	errNotFound := errors.New("not_found")
	errNotCovered := errors.New("not_covered")
	err = s.PortalKeys.Update(r.Context(), func(keys []portalkeys.Key) ([]portalkeys.Key, error) {
		for i := range keys {
			if keys[i].ID != keyID {
				continue
			}
			if !keys[i].Covers(website) {
				return nil, errNotCovered
			}
			oldCaps, hadOwn := keys[i].PerWebsite[website]
			if !hadOwn {
				oldCaps = keys[i].Allow
			}
			before = map[string]any{"allow": oldCaps, "own": hadOwn}
			if keys[i].PerWebsite == nil {
				keys[i].PerWebsite = map[string][]string{}
			}
			keys[i].PerWebsite[website] = caps
			after = map[string]any{"allow": caps, "own": true}
			cp := keys[i]
			updated = &cp
			return keys, nil
		}
		return nil, errNotFound
	})
	switch {
	case errors.Is(err, errNotFound):
		Problem(w, http.StatusNotFound, "not_found", "No such portal key.")
		return
	case errors.Is(err, errNotCovered):
		Problem(w, http.StatusBadRequest, "invalid", "This portal key does not cover website "+website+".")
		return
	case err != nil:
		Problem(w, http.StatusInternalServerError, "internal", "Could not update portal key.")
		return
	}
	s.recordPortalAudit(r.Context(), "portal_key.rights", keyID, website, before, after)
	writeJSON(w, toPortalKeyInfo(*updated))
}

func (s *Server) resetPortalKeyWebsite(w http.ResponseWriter, r *http.Request) {
	if !s.portalScopeCheck(w, r) {
		return
	}
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		Problem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	var updated *portalkeys.Key
	var before, after map[string]any
	errNotFound := errors.New("not_found")
	err := s.PortalKeys.Update(r.Context(), func(keys []portalkeys.Key) ([]portalkeys.Key, error) {
		for i := range keys {
			if keys[i].ID != keyID {
				continue
			}
			oldCaps, hadOwn := keys[i].PerWebsite[website]
			if !hadOwn {
				oldCaps = keys[i].Allow
			}
			before = map[string]any{"allow": oldCaps, "own": hadOwn}
			delete(keys[i].PerWebsite, website)
			after = map[string]any{"allow": keys[i].Allow, "own": false}
			cp := keys[i]
			updated = &cp
			return keys, nil
		}
		return nil, errNotFound
	})
	if errors.Is(err, errNotFound) {
		Problem(w, http.StatusNotFound, "not_found", "No such portal key.")
		return
	}
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not update portal key.")
		return
	}
	s.recordPortalAudit(r.Context(), "portal_key.rights", keyID, website, before, after)
	writeJSON(w, toPortalKeyInfo(*updated))
}

func (s *Server) setWebsiteDataFrom(w http.ResponseWriter, r *http.Request) {
	if !s.portalScopeCheck(w, r) {
		return
	}
	website := r.PathValue("website")
	if website == "" || len(website) > 253 {
		Problem(w, http.StatusBadRequest, "invalid", "Invalid website id.")
		return
	}
	var req struct {
		From string `json:"from"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxWriteBody)).Decode(&req); err != nil {
		Problem(w, http.StatusBadRequest, "invalid", "Body must be JSON with from.")
		return
	}
	val := strings.TrimSpace(req.From)
	var newVal string
	switch val {
	case "", "none":
		newVal = ""
	case "now":
		newVal = s.now().UTC().Format("2006-01-02T15:04:05Z")
	default:
		t, err := time.Parse(time.RFC3339, val)
		if err != nil {
			Problem(w, http.StatusBadRequest, "invalid", "from must be 'now', an RFC 3339 timestamp, or empty.")
			return
		}
		newVal = t.UTC().Format("2006-01-02T15:04:05Z")
	}

	raw, err := s.St.Get(r.Context(), integrationDataFromKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		Problem(w, http.StatusInternalServerError, "internal", "Could not read data_from.")
		return
	}
	m := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	oldVal := m[website]
	if newVal == "" {
		delete(m, website)
	} else {
		m[website] = newVal
	}
	outRaw, err := json.Marshal(m)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not encode data_from.")
		return
	}
	if err := s.St.Put(r.Context(), integrationDataFromKey, outRaw); err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not store data_from.")
		return
	}
	s.recordPortalAudit(r.Context(), "website.data_from", website, website, map[string]any{"data_from": oldVal}, map[string]any{"data_from": newVal})
	var respVal *string
	if newVal != "" {
		respVal = &newVal
	}
	writeJSON(w, map[string]any{"website": website, "data_from": respVal})
}

func (s *Server) recordPortalAudit(ctx context.Context, action, subject, website string, before, after any) {
	if s.Audit == nil {
		return
	}
	o, ok := auditlog.OriginOf(ctx)
	if !ok {
		return
	}
	e := o.Entry(action)
	e.Subject, e.Website, e.Before, e.After = subject, website, before, after
	_ = s.Audit.Tx(ctx, func(_ context.Context, rec *auditlog.Rec) error {
		rec.Add(e)
		return nil
	})
}
