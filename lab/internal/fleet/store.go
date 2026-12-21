package fleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bGroups     = []byte("groups")
	bGateways   = []byte("gateways")
	bBlocks     = []byte("blocks")
	bRules      = []byte("fleet_rules")
	bInbox      = []byte("inbox")
	bSeenSource = []byte("seen_source_incidents")
	bMeta       = []byte("meta")
)

var (
	ErrNotFound = errors.New("fleet: not found")
	ErrConflict = errors.New("fleet: conflict")
)

// storedGateway is the bbolt persistence shape for Gateway so the bearer token
// stays out of the JSON-serializable Gateway API type (M10).
type storedGateway struct {
	Gateway
	StoredToken string `json:"token,omitempty"`
}

func toStoredGateway(g Gateway) storedGateway {
	tok := g.Token
	g.Token = ""
	g.HasToken = tok != ""
	if g.Websites == nil {
		g.Websites = make([]WebsiteSnapshot, 0)
	}
	return storedGateway{Gateway: g, StoredToken: tok}
}

func fromStoredGateway(sg storedGateway) Gateway {
	g := sg.Gateway
	g.Token = sg.StoredToken
	g.HasToken = g.Token != ""
	if g.Websites == nil {
		g.Websites = make([]WebsiteSnapshot, 0)
	}
	return g
}

// Store persists the private Fleet Zone in <data>/fleet.db (separate from the
// IP-free lab store.db).
type Store struct {
	db *bolt.DB
}

// Open opens or creates <dir>/fleet.db with mode 0600 and seeds a default group
// if none exist yet.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "fleet.db")
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open fleet.db: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bGroups, bGateways, bBlocks, bRules, bInbox, bSeenSource, bMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		gb := tx.Bucket(bGroups)
		if gb.Stats().KeyN == 0 {
			def := Group{
				ID:               "default",
				TenantID:         DefaultTenant,
				Name:             "Standard-Gruppe",
				Description:      "Standardgruppe für neu angebundene Gateways.",
				BlockPropagation: BlockPropOff,
				RuleRollout:      RuleRolloutManual,
				UpdatedAt:        time.Now().UTC(),
			}
			raw, _ := json.Marshal(def)
			if err := gb.Put([]byte(def.ID), raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ── Groups ──

func (s *Store) ListGroups() ([]Group, error) {
	out := make([]Group, 0)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bGroups).ForEach(func(_, v []byte) error {
			var g Group
			if err := json.Unmarshal(v, &g); err == nil {
				out = append(out, g)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

func (s *Store) GetGroup(id string) (Group, error) {
	var g Group
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bGroups).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &g)
	})
	return g, err
}

func (s *Store) PutGroup(g Group) error {
	if g.TenantID == "" {
		g.TenantID = DefaultTenant
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bGroups).Put([]byte(g.ID), raw)
	})
}

func (s *Store) DeleteGroup(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bGroups).Get([]byte(id)) == nil {
			return ErrNotFound
		}
		// Refuse deleting a group that still has attached gateways (M9).
		var hasMembers bool
		_ = tx.Bucket(bGateways).ForEach(func(_, v []byte) error {
			var sg storedGateway
			if json.Unmarshal(v, &sg) == nil && sg.GroupID == id {
				hasMembers = true
			}
			return nil
		})
		if hasMembers {
			return ErrConflict
		}
		return tx.Bucket(bGroups).Delete([]byte(id))
	})
}

// ── Gateways ──

func (s *Store) ListGateways() ([]Gateway, error) {
	out := make([]Gateway, 0)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bGateways).ForEach(func(_, v []byte) error {
			var sg storedGateway
			if err := json.Unmarshal(v, &sg); err == nil {
				out = append(out, fromStoredGateway(sg))
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

func (s *Store) GetGateway(id string) (Gateway, error) {
	var g Gateway
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bGateways).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		var sg storedGateway
		if err := json.Unmarshal(v, &sg); err != nil {
			return err
		}
		g = fromStoredGateway(sg)
		return nil
	})
	return g, err
}

func (s *Store) PutGateway(g Gateway) error {
	if g.TenantID == "" {
		g.TenantID = DefaultTenant
	}
	raw, err := json.Marshal(toStoredGateway(g))
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bGateways).Put([]byte(g.ID), raw)
	})
}

// UpdateGatewaySync atomically updates only the sync fields of an existing
// gateway inside one transaction so concurrent SaveGateway edits are preserved
// and deleted gateways are never resurrected (H5).
func (s *Store) UpdateGatewaySync(id, status, version, lastErr string, lastSync *time.Time, websites []WebsiteSnapshot) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bGateways)
		v := bk.Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		var sg storedGateway
		if err := json.Unmarshal(v, &sg); err != nil {
			return err
		}
		sg.Status = status
		if version != "" {
			sg.Version = version
		}
		sg.LastError = lastErr
		if lastSync != nil {
			t := *lastSync
			sg.LastSyncAt = &t
		}
		if websites != nil {
			// Keep GroupID aligned with the current gateway record.
			for i := range websites {
				websites[i].GroupID = sg.GroupID
			}
			sg.Websites = websites
		}
		raw, err := json.Marshal(sg)
		if err != nil {
			return err
		}
		return bk.Put([]byte(id), raw)
	})
}

func (s *Store) DeleteGateway(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bGateways).Get([]byte(id)) == nil {
			return ErrNotFound
		}
		return tx.Bucket(bGateways).Delete([]byte(id))
	})
}

// ── Blocks ──

func (s *Store) ListBlocks(now time.Time) ([]FleetBlock, error) {
	out := make([]FleetBlock, 0)
	var expired [][]byte
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bBlocks).ForEach(func(k, v []byte) error {
			var b FleetBlock
			if err := json.Unmarshal(v, &b); err == nil {
				if !b.ExpiresAt.IsZero() && now.After(b.ExpiresAt) {
					expired = append(expired, append([]byte(nil), k...))
					return nil
				}
				if b.Targets == nil {
					b.Targets = make([]string, 0)
				}
				if b.Results == nil {
					b.Results = make([]TargetResult, 0)
				}
				out = append(out, b)
			}
			return nil
		})
	})
	if len(expired) > 0 {
		_ = s.db.Update(func(tx *bolt.Tx) error {
			bk := tx.Bucket(bBlocks)
			for _, k := range expired {
				_ = bk.Delete(k)
			}
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

func (s *Store) GetBlock(id string) (FleetBlock, error) {
	var b FleetBlock
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bBlocks).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &b)
	})
	return b, err
}

func (s *Store) PutBlock(b FleetBlock) error {
	if b.TenantID == "" {
		b.TenantID = DefaultTenant
	}
	if b.Targets == nil {
		b.Targets = make([]string, 0)
	}
	if b.Results == nil {
		b.Results = make([]TargetResult, 0)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bBlocks).Put([]byte(b.ID), raw)
	})
}

func (s *Store) DeleteBlock(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bBlocks).Get([]byte(id)) == nil {
			return ErrNotFound
		}
		return tx.Bucket(bBlocks).Delete([]byte(id))
	})
}

// ── Fleet Rules ──

func (s *Store) ListRules() ([]FleetRule, int, error) {
	out := make([]FleetRule, 0)
	var ver int
	err := s.db.View(func(tx *bolt.Tx) error {
		if raw := tx.Bucket(bMeta).Get([]byte("rule_version")); raw != nil {
			_ = json.Unmarshal(raw, &ver)
		}
		return tx.Bucket(bRules).ForEach(func(_, v []byte) error {
			var r FleetRule
			if err := json.Unmarshal(v, &r); err == nil {
				out = append(out, r)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, ver, err
}

func (s *Store) PutRule(r FleetRule) (int, error) {
	if r.TenantID == "" {
		r.TenantID = DefaultTenant
	}
	var ver int
	err := s.db.Update(func(tx *bolt.Tx) error {
		rb := tx.Bucket(bRules)
		if rb.Get([]byte(r.ID)) != nil {
			return ErrConflict
		}
		mb := tx.Bucket(bMeta)
		if raw := mb.Get([]byte("rule_version")); raw != nil {
			_ = json.Unmarshal(raw, &ver)
		}
		ver++
		r.Version = ver
		rawVer, _ := json.Marshal(ver)
		if err := mb.Put([]byte("rule_version"), rawVer); err != nil {
			return err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return rb.Put([]byte(r.ID), raw)
	})
	return ver, err
}

func (s *Store) DeleteRule(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bRules).Get([]byte(id)) == nil {
			return ErrNotFound
		}
		return tx.Bucket(bRules).Delete([]byte(id))
	})
}

// ── Inbox & Seen Incidents (loop prevention) ──

func (s *Store) ListInbox() ([]InboxItem, error) {
	out := make([]InboxItem, 0)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bInbox).ForEach(func(_, v []byte) error {
			var it InboxItem
			if err := json.Unmarshal(v, &it); err == nil {
				out = append(out, it)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

func (s *Store) GetInbox(id string) (InboxItem, error) {
	var it InboxItem
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bInbox).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &it)
	})
	return it, err
}

func (s *Store) PutInbox(it InboxItem) error {
	if it.TenantID == "" {
		it.TenantID = DefaultTenant
	}
	raw, err := json.Marshal(it)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bInbox).Put([]byte(it.ID), raw)
	})
}

func (s *Store) DeleteInbox(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bInbox).Get([]byte(id)) == nil {
			return ErrNotFound
		}
		return tx.Bucket(bInbox).Delete([]byte(id))
	})
}

func (s *Store) IsIncidentSeen(gatewayID, incident string) bool {
	var seen bool
	_ = s.db.View(func(tx *bolt.Tx) error {
		seen = tx.Bucket(bSeenSource).Get([]byte(gatewayID+":"+incident)) != nil
		return nil
	})
	return seen
}

// MarkIncidentSeen records gatewayID+":"+incident as already processed.
func (s *Store) MarkIncidentSeen(gatewayID, incident string) error {
	if gatewayID == "" || incident == "" {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bSeenSource).Put([]byte(gatewayID+":"+incident), []byte("1"))
	})
}
