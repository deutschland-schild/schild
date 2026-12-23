package impl

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	clustercontract "github.com/deutschland-schild/schild/contract/cluster"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// WebsiteAllowlistKey is the row of schild.db with the own IPs of the websites.
const WebsiteAllowlistKey = "website_allowlist_v1"

var websiteHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (s *AllowlistService) CheckWebsiteEntry(e allowlist.WebsiteAllowlistEntry, now time.Time) (checked allowlist.WebsiteAllowlistEntry, refusal string) {
	e.IP = strings.TrimSpace(e.IP)
	e.CIDR = strings.TrimSpace(e.CIDR)
	e.Host = strings.ToLower(strings.TrimSpace(e.Host))
	e.Label = strings.TrimSpace(e.Label)
	e.Expires = strings.TrimSpace(e.Expires)

	given := 0
	for _, v := range []string{e.IP, e.CIDR, e.Host} {
		if v != "" {
			given++
		}
	}
	if given != 1 {
		return e, "Give exactly one of ip, cidr or host."
	}
	if e.Host != "" {
		if len(e.Host) > 253 || !websiteHostPattern.MatchString(e.Host) {
			return e, "host must be a valid DNS hostname."
		}
	} else {
		prefix, err := integrationapi.ParseWebsitePrefix(e.IP, e.CIDR)
		if err != nil {
			return e, err.Error()
		}
		if e.IP != "" {
			e.IP = prefix.Addr().String()
		} else {
			e.CIDR = prefix.String()
		}
	}
	if e.Label == "" || len(e.Label) > contract.MaxAllowlistLabel || contractapi.Sanitize(e.Label, contract.MaxAllowlistLabel) != e.Label {
		return e, "label must be 1 to 100 bytes without control characters."
	}
	if e.Expires == "" || e.Expires == "never" {
		e.Expires = "never"
		return e, ""
	}
	expires, err := time.Parse(time.RFC3339, e.Expires)
	if err != nil || !expires.After(now) {
		return e, "expires must be 'never' or an RFC 3339 timestamp in the future."
	}
	e.Expires = expires.UTC().Format(time.RFC3339)
	return e, ""
}

func (s *AllowlistService) AddToWebsite(ctx context.Context, e allowlist.WebsiteAllowlistEntry) (allowlist.WebsiteAllowlistEntry, error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return allowlist.WebsiteAllowlistEntry{}, err
	}
	now := time.Now().UTC()
	list = slices.DeleteFunc(list, func(old allowlist.WebsiteAllowlistEntry) bool { return websiteEntryExpired(&old, now) })
	count := 0
	for _, old := range list {
		if old.Website == e.Website && old.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxAllowlistPerWebsite {
		return allowlist.WebsiteAllowlistEntry{}, allowlist.ErrWebsiteAllowlistFull
	}
	e.ID, e.Level, e.CreatedAt, e.SetBy = "wa_"+msg.NewID()[:12], allowlist.AllowNoBlock, now, contractapi.SetByIntegration
	if e.Expires == "" {
		e.Expires = "never"
	}
	added := allowEntryOf(&e)
	if err := s.storeWebsiteEntries(ctx, append(list, e), auditlog.One("allowlist.add", e.ID, e.Website, nil, added.AuditState())); err != nil {
		return allowlist.WebsiteAllowlistEntry{}, err
	}
	return e, nil
}

func (s *AllowlistService) RemoveFromWebsite(ctx context.Context, website, id string) (found, own bool, err error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return false, false, err
	}
	index := slices.IndexFunc(list, func(e allowlist.WebsiteAllowlistEntry) bool { return e.ID == id && e.Website == website })
	if index < 0 {
		return false, false, nil
	}
	if list[index].SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	old := allowEntryOf(&list[index])
	return true, true, s.storeWebsiteEntries(ctx, slices.Delete(list, index, index+1), auditlog.One("allowlist.remove", id, website, old.AuditState(), nil))
}

func (s *AllowlistService) EntriesOfWebsite(ctx context.Context, website string) []allowlist.WebsiteAllowlistEntry {
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []allowlist.WebsiteAllowlistEntry
	for _, e := range list {
		if e.Website == website && !websiteEntryExpired(&e, now) {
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
		if e.Website != "" && !websiteEntryExpired(&e, now) {
			out = append(out, allowEntryOf(&e))
		}
	}
	return out
}

func (s *AllowlistService) readWebsiteEntries(ctx context.Context) ([]allowlist.WebsiteAllowlistEntry, error) {
	raw, err := s.core.Store.Get(ctx, WebsiteAllowlistKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []allowlist.WebsiteAllowlistEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// storeWebsiteEntries stores the own IPs of all websites with the audit entries of the
// change and puts them in force. Called with websitesLock held.
func (s *AllowlistService) storeWebsiteEntries(ctx context.Context, list []allowlist.WebsiteAllowlistEntry, auditEntries func(auditlog.Origin) []auditlog.Entry) error {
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

// allowEntryOf: the entry always has the level no_block, whatever is stored: a website cannot switch
// the WAF off.
func allowEntryOf(e *allowlist.WebsiteAllowlistEntry) store.AllowEntry {
	return store.AllowEntry{ID: e.ID, Website: e.Website, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
		Level: allowlist.AllowNoBlock, Expires: e.Expires, CreatedAt: e.CreatedAt, Source: e.SetBy}
}

func websiteEntryExpired(e *allowlist.WebsiteAllowlistEntry, now time.Time) bool {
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
