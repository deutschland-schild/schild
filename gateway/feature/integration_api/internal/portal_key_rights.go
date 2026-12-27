package internal

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/internal/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// Why a change of the rights of a key is refused.
var (
	errNoSuchKey         = errors.New("no such portal key")
	errWebsiteNotCovered = errors.New("the portal key does not cover the website")
	errInvalidDataFrom   = errors.New("not now, a time as RFC 3339, or empty")
)

func (s *IntegrationAPIService) PortalKeys(ctx context.Context) ([]portal_api_keys.Key, error) {
	return s.portalKeys.List(ctx)
}

// SetRights gives a key rights of its own for a website it covers, in place of those it has
// for every website. It returns errNoSuchKey or errWebsiteNotCovered.
func (s *IntegrationAPIService) SetRights(ctx context.Context, keyID, website string, capabilities []string) (*portal_api_keys.Key, error) {
	return s.changeRights(ctx, keyID, website, func(key *portal_api_keys.Key) (after map[string]any, err error) {
		if !key.Covers(website) {
			return nil, errWebsiteNotCovered
		}
		if key.PerWebsite == nil {
			key.PerWebsite = map[string][]string{}
		}
		key.PerWebsite[website] = capabilities
		return map[string]any{"allow": capabilities, "own": true}, nil
	})
}

// ResetRights takes the own rights for a website away. It returns errNoSuchKey.
func (s *IntegrationAPIService) ResetRights(ctx context.Context, keyID, website string) (*portal_api_keys.Key, error) {
	return s.changeRights(ctx, keyID, website, func(key *portal_api_keys.Key) (after map[string]any, err error) {
		delete(key.PerWebsite, website)
		return map[string]any{"allow": key.Allow, "own": false}, nil
	})
}

// changeRights stores what change does to the key, and returns the key after it. change
// returns what the audit log shows as the rights after it.
func (s *IntegrationAPIService) changeRights(ctx context.Context, keyID, website string, change func(key *portal_api_keys.Key) (after map[string]any, err error)) (*portal_api_keys.Key, error) {
	var updated *portal_api_keys.Key
	var before, after map[string]any
	err := s.portalAudited(ctx, "portal_key.rights", keyID, website, func(ctx context.Context) (any, any, error) {
		err := s.portalKeys.Update(ctx, func(keys []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
			for i := range keys {
				if keys[i].ID != keyID {
					continue
				}
				rights, hadOwn := keys[i].PerWebsite[website]
				if !hadOwn {
					rights = keys[i].Allow
				}
				before = map[string]any{"allow": rights, "own": hadOwn}
				var err error
				if after, err = change(&keys[i]); err != nil {
					return nil, err
				}
				key := keys[i]
				updated = &key
				return keys, nil
			}
			return nil, errNoSuchKey
		})
		return before, after, err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// SetDataFrom says since when a website shows its data to a portal: "now", a time as RFC 3339,
// or all of it with "none" or "". It returns the time as stored, "" for all, or
// errInvalidDataFrom.
func (s *IntegrationAPIService) SetDataFrom(ctx context.Context, website, from string) (stored string, err error) {
	switch from = strings.TrimSpace(from); from {
	case "", "none":
	case "now":
		stored = s.now().UTC().Format("2006-01-02T15:04:05Z")
	default:
		t, err := time.Parse(time.RFC3339, from)
		if err != nil {
			return "", errInvalidDataFrom
		}
		stored = t.UTC().Format("2006-01-02T15:04:05Z")
	}
	err = s.portalAudited(ctx, "website.data_from", website, website, func(ctx context.Context) (any, any, error) {
		raw, err := s.store.Get(ctx, dataFromKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
		}
		m := map[string]string{}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		old := m[website]
		if stored == "" {
			delete(m, website)
		} else {
			m[website] = stored
		}
		changed, err := json.Marshal(m)
		if err != nil {
			return nil, nil, err
		}
		return map[string]any{"data_from": old}, map[string]any{"data_from": stored}, s.store.Put(ctx, dataFromKey, changed)
	})
	return stored, err
}

// portalAudited runs write and records its audit entry in the same
// transaction of schild.db (contracts/audit.md section 4): when the entry
// cannot be written the change is not made, and the caller answers an
// error. write returns what the entry shows as before and after. A call
// without an origin writes the change alone.
func (s *IntegrationAPIService) portalAudited(ctx context.Context, action, subject, website string, write func(ctx context.Context) (before, after any, err error)) error {
	o, ok := audit_log.OriginOf(ctx)
	if !ok {
		_, _, err := write(ctx)
		return err
	}
	return s.auditLog.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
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
