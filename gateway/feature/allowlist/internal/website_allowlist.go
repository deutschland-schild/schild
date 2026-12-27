package internal

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/integration"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// WebsiteAllowlistKey is the row of schild.db with the own IPs of the websites.
const WebsiteAllowlistKey = "website_allowlist_v1"

// WebsiteAllowlistEntry is an own IP of one website as stored (FEAT-04 §5, ADR-0009).
type WebsiteAllowlistEntry struct {
	ID         string       `json:"id"`
	Website    string       `json:"website"`
	IP         string       `json:"ip,omitempty"`
	CIDR       string       `json:"cidr,omitempty"`
	Host       string       `json:"host,omitempty"`
	Label      string       `json:"label"`
	Level      allow.Level  `json:"level"` // always NoBlock
	Expires    allow.Expiry `json:"expires"`
	CreatedAt  time.Time    `json:"created_at"`
	SetBy      author.Kind  `json:"set_by"` // integration | dashboard
	TokenID    string       `json:"token_id,omitempty"`
	TokenLabel string       `json:"token_label,omitempty"`
	Actor      string       `json:"actor,omitempty"`
}

// errWebsiteAllowlistFull: the website has contract/integration.MaxAllowlistPerWebsite.
var errWebsiteAllowlistFull = errors.New("website holds the maximum number of own IPs")

var websiteHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

const expiryRefused = "expires must be 'never' or an RFC 3339 timestamp in the future."

// CheckWebsiteEntry returns e as AddToWebsite takes it, or why it is refused.
func (s *AllowlistService) CheckWebsiteEntry(e WebsiteAllowlistEntry, now time.Time) (checked WebsiteAllowlistEntry, refusal string) {
	e.IP = strings.TrimSpace(e.IP)
	e.CIDR = strings.TrimSpace(e.CIDR)
	e.Host = strings.ToLower(strings.TrimSpace(e.Host))
	e.Label = strings.TrimSpace(e.Label)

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
		prefix, err := integration_api.ParseWebsitePrefix(e.IP, e.CIDR)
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
	if e.Expires.Passed(now) {
		return e, expiryRefused
	}
	return e, ""
}

// AddToWebsite stores e for e.Website and puts it in force. It returns errWebsiteAllowlistFull when
// the website has the maximum.
func (s *AllowlistService) AddToWebsite(ctx context.Context, e WebsiteAllowlistEntry) (WebsiteAllowlistEntry, error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return WebsiteAllowlistEntry{}, err
	}
	now := time.Now().UTC()
	list = slices.DeleteFunc(list, func(old WebsiteAllowlistEntry) bool { return old.Expires.Passed(now) })
	count := 0
	for _, old := range list {
		if old.Website == e.Website && old.SetBy == author.Integration {
			count++
		}
	}
	if count >= contract.MaxAllowlistPerWebsite {
		return WebsiteAllowlistEntry{}, errWebsiteAllowlistFull
	}
	e.ID, e.Level, e.CreatedAt, e.SetBy = "wa_"+msg.NewID()[:12], allow.NoBlock, now, author.Integration
	added := allowEntryOf(&e)
	if err := s.storeWebsiteEntries(ctx, append(list, e), audit_log.One("allowlist.add", e.ID, e.Website, nil, added.AuditState())); err != nil {
		return WebsiteAllowlistEntry{}, err
	}
	return e, nil
}

// RemoveFromWebsite removes an entry that a portal set, and leaves any other.
func (s *AllowlistService) RemoveFromWebsite(ctx context.Context, website, id string) (integration.Removal, error) {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return integration.NotFound, err
	}
	index := slices.IndexFunc(list, func(e WebsiteAllowlistEntry) bool { return e.ID == id && e.Website == website })
	if index < 0 {
		return integration.NotFound, nil
	}
	if list[index].SetBy != author.Integration {
		return integration.NotOwn, nil
	}
	old := allowEntryOf(&list[index])
	return integration.Removed, s.storeWebsiteEntries(ctx, slices.Delete(list, index, index+1), audit_log.One("allowlist.remove", id, website, old.AuditState(), nil))
}

// EntriesOfWebsite are those that have not expired.
func (s *AllowlistService) EntriesOfWebsite(ctx context.Context, website string) []WebsiteAllowlistEntry {
	list, err := s.readWebsiteEntries(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []WebsiteAllowlistEntry
	for _, e := range list {
		if e.Website == website && !e.Expires.Passed(now) {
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
		if e.Website != "" && !e.Expires.Passed(now) {
			out = append(out, allowEntryOf(&e))
		}
	}
	return out
}

func (s *AllowlistService) readWebsiteEntries(ctx context.Context) ([]WebsiteAllowlistEntry, error) {
	raw, err := s.store.Get(ctx, WebsiteAllowlistKey)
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
func (s *AllowlistService) storeWebsiteEntries(ctx context.Context, list []WebsiteAllowlistEntry, auditEntries func(audit_log.Origin) []audit_log.AuditEntry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := s.audit.Change(ctx, auditEntries, func(ctx context.Context) error { return s.store.Put(ctx, WebsiteAllowlistKey, raw) }); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}

// allowEntryOf: the entry always has the level no_block, whatever is stored: a website cannot switch
// the WAF off.
func allowEntryOf(e *WebsiteAllowlistEntry) store.AllowEntry {
	return store.AllowEntry{ID: e.ID, Website: e.Website, IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
		Level: allow.NoBlock, Expires: e.Expires, CreatedAt: e.CreatedAt, Source: e.SetBy}
}
