package allowlist

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// WebsitesKey is the row of schild.db with the own IPs of the websites.
const WebsitesKey = "website_allowlist_v1"

// WebsiteEntry is one website-scoped own IP as stored (FEAT-04 §5, ADR-0009).
type WebsiteEntry struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Host       string    `json:"host,omitempty"`
	Label      string    `json:"label"`
	Level      string    `json:"level"`   // always modules.AllowNoBlock
	Expires    string    `json:"expires"` // "never" or RFC3339
	CreatedAt  time.Time `json:"created_at"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// ErrWebsiteFull: the website holds contract.MaxAllowlistPerWebsite.
var ErrWebsiteFull = errors.New("website holds the maximum number of own IPs")

func (e *WebsiteEntry) expired(now time.Time) bool {
	if e.Expires == "" || e.Expires == "never" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.Expires)
	return err == nil && !now.Before(t)
}

// entry is e as an entry of AllowlistState, always of the level no_block.
func (e *WebsiteEntry) entry() store.AllowEntry {
	return store.AllowEntry{ID: e.ID, Website: e.Website, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
		Level: modules.AllowNoBlock, Expires: e.Expires, CreatedAt: e.CreatedAt, Source: e.SetBy}
}

func (s *Service) readWebsites(ctx context.Context) ([]WebsiteEntry, error) {
	raw, err := s.core.Store.Get(ctx, WebsitesKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []WebsiteEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// websiteEntries are the own IPs of all websites for AllowlistState.
func (s *Service) websiteEntries(ctx context.Context) []store.AllowEntry {
	list, err := s.readWebsites(ctx)
	if err != nil {
		s.core.Log.Warn("website allowlist unreadable", "err", err)
		return nil
	}
	now := time.Now().UTC()
	out := make([]store.AllowEntry, 0, len(list))
	for _, e := range list {
		if e.Website != "" && !e.expired(now) {
			out = append(out, e.entry())
		}
	}
	return out
}

func (s *Service) Website(ctx context.Context, website string) []WebsiteEntry {
	list, err := s.readWebsites(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []WebsiteEntry
	for _, e := range list {
		if e.Website == website && !e.expired(now) {
			out = append(out, e)
		}
	}
	return out
}

// AddToWebsite stores e, an own IP a portal sets for e.Website, and puts it in
// force. It returns ErrWebsiteFull when the website holds the maximum.
func (s *Service) AddToWebsite(ctx context.Context, e WebsiteEntry) (WebsiteEntry, error) {
	s.websitesMu.Lock()
	defer s.websitesMu.Unlock()
	list, err := s.readWebsites(ctx)
	if err != nil {
		return WebsiteEntry{}, err
	}
	now := time.Now().UTC()
	list = slices.DeleteFunc(list, func(old WebsiteEntry) bool { return old.expired(now) })
	count := 0
	for _, old := range list {
		if old.Website == e.Website && old.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxAllowlistPerWebsite {
		return WebsiteEntry{}, ErrWebsiteFull
	}
	e.ID, e.Level, e.CreatedAt, e.SetBy = "wa_"+msg.NewID()[:12], modules.AllowNoBlock, now, contractapi.SetByIntegration
	if e.Expires == "" {
		e.Expires = "never"
	}
	added := e.entry()
	if err := s.putWebsites(ctx, append(list, e), auditlog.One("allowlist.add", e.ID, e.Website, nil, added.AuditState())); err != nil {
		return WebsiteEntry{}, err
	}
	return e, nil
}

// RemoveFromWebsite removes an own IP of a website that was set through the
// integration API. found is false for an entry the website does not have, own
// for one that was set another way: it stays.
func (s *Service) RemoveFromWebsite(ctx context.Context, website, id string) (found, own bool, err error) {
	s.websitesMu.Lock()
	defer s.websitesMu.Unlock()
	list, err := s.readWebsites(ctx)
	if err != nil {
		return false, false, err
	}
	i := slices.IndexFunc(list, func(e WebsiteEntry) bool { return e.ID == id && e.Website == website })
	if i < 0 {
		return false, false, nil
	}
	if list[i].SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	old := list[i].entry()
	return true, true, s.putWebsites(ctx, slices.Delete(list, i, i+1), auditlog.One("allowlist.remove", id, website, old.AuditState(), nil))
}

// putWebsites stores the own IPs of all websites with the audit entries of the
// change and puts them in force. Called with websitesMu held.
func (s *Service) putWebsites(ctx context.Context, list []WebsiteEntry, entries func(auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := s.core.Audit.Change(ctx, entries, func(ctx context.Context) error { return s.core.Store.Put(ctx, WebsitesKey, raw) }); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}

var _ modules.HasSharedValues = (*Service)(nil)

// SharedValues are the own IPs of the websites. Those of the operator are a
// table of schild.db, which the group shares by itself.
func (s *Service) SharedValues() []modules.SharedValue {
	return []modules.SharedValue{{Key: WebsitesKey, ListID: "id", Take: s.takeWebsites}}
}

func (s *Service) takeWebsites(ctx context.Context, old, v []byte) error {
	s.websitesMu.Lock()
	defer s.websitesMu.Unlock()
	if err := s.core.Store.Swap(ctx, WebsitesKey, old, v); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}
