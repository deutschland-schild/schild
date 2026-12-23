package impl

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	clustercontract "github.com/deutschland-schild/schild/contract/cluster"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// WebsiteAllowlistEntry is an own IP of one website as stored (FEAT-04 §5, ADR-0009).
type WebsiteAllowlistEntry struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Host       string    `json:"host,omitempty"`
	Label      string    `json:"label"`
	Level      string    `json:"level"`   // always allowlist.AllowNoBlock
	Expires    string    `json:"expires"` // "never" or RFC3339
	CreatedAt  time.Time `json:"created_at"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// WebsiteAllowlistKey is the row of schild.db with the own IPs of the websites.
const WebsiteAllowlistKey = "website_allowlist_v1"

// errWebsiteAllowlistFull: the website holds contract.MaxAllowlistPerWebsite.
var errWebsiteAllowlistFull = errors.New("website holds the maximum number of own IPs")

// AddToWebsite stores e, an own IP a portal sets for e.Website, and puts it in
// force. It returns errWebsiteAllowlistFull when the website holds the maximum.
func (s *AllowlistService) AddToWebsite(ctx context.Context, e WebsiteAllowlistEntry) (WebsiteAllowlistEntry, error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return WebsiteAllowlistEntry{}, err
	}
	now := time.Now().UTC()
	list = slices.DeleteFunc(list, func(old WebsiteAllowlistEntry) bool { return old.expired(now) })
	count := 0
	for _, old := range list {
		if old.Website == e.Website && old.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxAllowlistPerWebsite {
		return WebsiteAllowlistEntry{}, errWebsiteAllowlistFull
	}
	e.ID, e.Level, e.CreatedAt, e.SetBy = "wa_"+msg.NewID()[:12], allowlist.AllowNoBlock, now, contractapi.SetByIntegration
	if e.Expires == "" {
		e.Expires = "never"
	}
	added := e.allowEntry()
	if err := s.storeWebsiteEntries(ctx, append(list, e), auditlog.One("allowlist.add", e.ID, e.Website, nil, added.AuditState())); err != nil {
		return WebsiteAllowlistEntry{}, err
	}
	return e, nil
}

// RemoveFromWebsite removes an own IP of a website that was set through the
// integration API. found is false for an entry the website does not have, own
// for one that was set another way: it stays.
func (s *AllowlistService) RemoveFromWebsite(ctx context.Context, website, id string) (found, own bool, err error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return false, false, err
	}
	index := slices.IndexFunc(list, func(e WebsiteAllowlistEntry) bool { return e.ID == id && e.Website == website })
	if index < 0 {
		return false, false, nil
	}
	if list[index].SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	old := list[index].allowEntry()
	return true, true, s.storeWebsiteEntries(ctx, slices.Delete(list, index, index+1), auditlog.One("allowlist.remove", id, website, old.AuditState(), nil))
}

func (s *AllowlistService) entriesOfWebsite(ctx context.Context, website string) []WebsiteAllowlistEntry {
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []WebsiteAllowlistEntry
	for _, e := range list {
		if e.Website == website && !e.expired(now) {
			out = append(out, e)
		}
	}
	return out
}

// unexpiredWebsiteEntries are those of all websites. When they cannot be read the others
// still count, so that is no error.
func (s *AllowlistService) unexpiredWebsiteEntries(ctx context.Context) []store.AllowEntry {
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		s.core.Log.Warn("website allowlist unreadable", "err", err)
		return nil
	}
	now := time.Now().UTC()
	out := make([]store.AllowEntry, 0, len(list))
	for _, e := range list {
		if e.Website != "" && !e.expired(now) {
			out = append(out, e.allowEntry())
		}
	}
	return out
}

func (s *AllowlistService) readWebsiteEntries(ctx context.Context) ([]WebsiteAllowlistEntry, error) {
	raw, err := s.core.Store.Get(ctx, WebsiteAllowlistKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []WebsiteAllowlistEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// storeWebsiteEntries stores the own IPs of all websites with the audit entries of the
// change and puts them in force. Called with websitesLock held.
func (s *AllowlistService) storeWebsiteEntries(ctx context.Context, list []WebsiteAllowlistEntry, auditEntries func(auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := s.core.Audit.Change(ctx, auditEntries, func(ctx context.Context) error { return s.core.Store.Put(ctx, WebsiteAllowlistKey, raw) }); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}

// SharedValues are the own IPs of the websites, SharedTables those of the operator.
func (s *AllowlistService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: WebsiteAllowlistKey, ListID: "id", Take: s.takeSharedWebsiteEntries}}
}

func (s *AllowlistService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: clustercontract.ClassAccess, Name: "allowlist", Taken: func(ctx context.Context) { _ = s.Reload(ctx) }}}
}

func (s *AllowlistService) takeSharedWebsiteEntries(ctx context.Context, old, value []byte) error {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	if err := s.core.Store.Swap(ctx, WebsiteAllowlistKey, old, value); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}

// allowEntry always has the level no_block, whatever is stored: a website cannot switch
// the WAF off.
func (e *WebsiteAllowlistEntry) allowEntry() store.AllowEntry {
	return store.AllowEntry{ID: e.ID, Website: e.Website, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
		Level: allowlist.AllowNoBlock, Expires: e.Expires, CreatedAt: e.CreatedAt, Source: e.SetBy}
}

func (e *WebsiteAllowlistEntry) expired(now time.Time) bool {
	if e.Expires == "" || e.Expires == "never" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.Expires)
	return err == nil && !now.Before(t)
}

var (
	_ cluster.HasSharedValues = (*AllowlistService)(nil)
	_ cluster.HasSharedTables = (*AllowlistService)(nil)
)
