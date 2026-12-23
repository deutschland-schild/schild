package impl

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
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// maxAgentBody bounds the body of a write.
const maxAgentBody = 1 << 10

// portalKeyInfo is the public view of a portal key in the Agent API.
// It never includes the secret, hash, or session signing key.
type portalKeyInfo struct {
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

// portalKeyList is the answer of listAgentPortalKeys.
type portalKeyList struct {
	Items []portalKeyInfo `json:"items"`
}

// AgentEndpoints are the operations of this module in the agent API: the rights of
// the portal keys, and since when a website shows its data (ADR-0009). They
// are there with the listener of this API closed too.
func (s *IntegrationAPIService) AgentEndpoints() []agentapi.Endpoint {
	route := func(method, path, op string, h http.HandlerFunc) agentapi.Endpoint {
		return agentapi.Endpoint{Method: method, Path: path, Operation: op, Handler: h, Writes: method != http.MethodGet, Scope: contractapi.ScopePortalWrite,
			NoScope: "This token may not manage portal keys. Create one on the host: schild token add --scope portal:write --expires 90d --label NAME"}
	}
	return []agentapi.Endpoint{
		route("GET", "/portal-keys", "listAgentPortalKeys", s.listPortalKeys),
		route("PUT", "/portal-keys/{key}/websites/{website}", contractapi.OpSetPortalKeyWebsite, s.setPortalKeyWebsite),
		route("DELETE", "/portal-keys/{key}/websites/{website}", contractapi.OpResetPortalKeyWebsite, s.resetPortalKeyWebsite),
		route("PUT", "/portal-keys/data-from/{website}", contractapi.OpSetWebsiteDataFrom, s.setWebsiteDataFrom),
	}
}

func (s *IntegrationAPIService) listPortalKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.portalKeys.List(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not read portal keys.")
		return
	}
	out := portalKeyList{Items: make([]portalKeyInfo, 0, len(keys))}
	for _, k := range keys {
		out.Items = append(out.Items, toPortalKeyInfo(k))
	}
	writeJSON(w, out)
}

func (s *IntegrationAPIService) setPortalKeyWebsite(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	var req struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxAgentBody)).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "Body must be JSON with capabilities.")
		return
	}
	caps, err := integration.CheckCapabilities(req.Capabilities)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	var updated *portal_api_keys.Key
	var before, after map[string]any
	errNotFound := errors.New("not_found")
	errNotCovered := errors.New("not_covered")
	err = s.portalAudited(r.Context(), "portal_key.rights", keyID, website, func(ctx context.Context) (any, any, error) {
		err := s.portalKeys.Update(ctx, func(keys []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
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
		return before, after, err
	})
	switch {
	case errors.Is(err, errNotFound):
		writeProblem(w, http.StatusNotFound, "not_found", "No such portal key.")
		return
	case errors.Is(err, errNotCovered):
		writeProblem(w, http.StatusBadRequest, "invalid", "This portal key does not cover website "+website+".")
		return
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not update portal key.")
		return
	}
	writeJSON(w, toPortalKeyInfo(*updated))
}

func (s *IntegrationAPIService) resetPortalKeyWebsite(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("key")
	website := r.PathValue("website")
	if !integration.ValidKeyID(keyID) || website == "" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Invalid portal key id or website.")
		return
	}
	var updated *portal_api_keys.Key
	var before, after map[string]any
	errNotFound := errors.New("not_found")
	err := s.portalAudited(r.Context(), "portal_key.rights", keyID, website, func(ctx context.Context) (any, any, error) {
		err := s.portalKeys.Update(ctx, func(keys []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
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
		return before, after, err
	})
	if errors.Is(err, errNotFound) {
		writeProblem(w, http.StatusNotFound, "not_found", "No such portal key.")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not update portal key.")
		return
	}
	writeJSON(w, toPortalKeyInfo(*updated))
}

func (s *IntegrationAPIService) setWebsiteDataFrom(w http.ResponseWriter, r *http.Request) {
	website := r.PathValue("website")
	if website == "" || len(website) > 253 {
		writeProblem(w, http.StatusBadRequest, "invalid", "Invalid website id.")
		return
	}
	var req struct {
		From string `json:"from"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxAgentBody)).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "Body must be JSON with from.")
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
			writeProblem(w, http.StatusBadRequest, "invalid", "from must be 'now', an RFC 3339 timestamp, or empty.")
			return
		}
		newVal = t.UTC().Format("2006-01-02T15:04:05Z")
	}

	// The value and its entry are one change in schild.db.
	err := s.portalAudited(r.Context(), "website.data_from", website, website, func(ctx context.Context) (any, any, error) {
		raw, err := s.store.Get(ctx, dataFromKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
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
			return nil, nil, err
		}
		return map[string]any{"data_from": oldVal}, map[string]any{"data_from": newVal}, s.store.Put(ctx, dataFromKey, outRaw)
	})
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not store data_from.")
		return
	}
	var respVal *string
	if newVal != "" {
		respVal = &newVal
	}
	writeJSON(w, map[string]any{"website": website, "data_from": respVal})
}

// portalAudited runs write and records its audit entry in the same
// transaction of schild.db (contracts/audit.md section 4): when the entry
// cannot be written the change is not made, and the caller answers an
// error. write returns what the entry shows as before and after. A call
// without an origin, or a gateway without an audit log, writes the change
// alone.
func (s *IntegrationAPIService) portalAudited(ctx context.Context, action, subject, website string, write func(ctx context.Context) (before, after any, err error)) error {
	o, ok := auditlog.OriginOf(ctx)
	if s.auditLog == nil || !ok {
		_, _, err := write(ctx)
		return err
	}
	return s.auditLog.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		before, after, err := write(ctx)
		if err != nil {
			return err
		}
		e := o.Entry(action)
		e.Subject, e.Website, e.Before, e.After = subject, website, before, after
		rec.Add(e)
		return nil
	})
}

func toPortalKeyInfo(k portal_api_keys.Key) portalKeyInfo {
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
	return portalKeyInfo{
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
