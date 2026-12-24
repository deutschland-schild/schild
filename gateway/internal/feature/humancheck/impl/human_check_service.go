package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/for_dashboard_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// HumanCheckService is the browser check of one config: what the gate asks, and the
// changes of the policies, which it stores. All that lasts longer is in HumanCheckState.
type HumanCheckService struct {
	*HumanCheckState

	// dependencies
	core modules.SchildCore
}

const keyRotationJob = "human_check_keys"

// KeysLookNS is how often the age of the keys is looked at, in nanoseconds: 0
// is every hour, less than 0 is never. Only tests set it.
var KeysLookNS atomic.Int64

var errUnknownWebsite = errors.New("unknown website")

func NewHumanCheckService(core modules.SchildCore, state *HumanCheckState) *HumanCheckService {
	return &HumanCheckService{HumanCheckState: state, core: core}
}

// LoadHumanCheckState returns the state with what lies in schild.db, which it makes at the
// first start. It rotates keys older than 24 h.
func LoadHumanCheckState(ctx context.Context, core modules.SchildCore) (*HumanCheckState, error) {
	now := time.Now().UTC()
	stored := NewPersistentHumanCheckState(now)
	dirty := false
	raw, err := core.Store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
		dirty = true
	case err != nil:
		return nil, fmt.Errorf("human check: %w", err)
	default:
		if err := json.Unmarshal(raw, stored); err != nil {
			return nil, fmt.Errorf("human check: %w", err)
		}
		if stored.Entries == nil {
			stored.Entries = map[string]*humancheck.StoredHumanCheckPolicy{}
		}
		if !hc.ValidPrefix(stored.Prefix) || len(stored.ChallengeKey) == 0 || len(stored.ClearanceKey) == 0 {
			fresh := NewPersistentHumanCheckState(now)
			if !hc.ValidPrefix(stored.Prefix) {
				stored.Prefix = fresh.Prefix
			}
			if len(stored.ChallengeKey) == 0 {
				stored.ChallengeKey = fresh.ChallengeKey
			}
			if len(stored.ClearanceKey) == 0 {
				stored.ClearanceKey = fresh.ClearanceKey
			}
			stored.KeysRotatedAt = now
			dirty = true
		} else if now.Sub(stored.KeysRotatedAt) >= keyRotationInterval && !core.InGroup {
			// A node of a group does not rotate at its start: the group
			// rotates once for all (rotateKeys), or every node that restarts
			// would put the visitors of the others through the check again.
			stored.rotateKeys(now)
			dirty = true
		}
	}
	service := NewHumanCheckService(core, NewHumanCheckState())
	if dirty {
		if err := service.storeAndPutInForce(ctx, stored, nil); err != nil {
			return nil, fmt.Errorf("human check: %w", err)
		}
	}
	service.HumanCheckState.PutInForce(stored)
	return service.HumanCheckState, nil
}

func (*HumanCheckService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*HumanCheckService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start has nothing to do: no work runs in the background.
func (s *HumanCheckService) Start() {}

func (s *HumanCheckService) Stop() {}

func (s *HumanCheckService) DashboardEndpoints() []dashboard.Endpoint {
	return for_dashboard_api.Endpoints(s, s.core.Log)
}

// HasSettings reports whether a website has a policy that a reload could leave
// behind.
func (s *HumanCheckService) HasSettings(website string) bool { return s.Lookup(website) != nil }

func (s *HumanCheckService) SetPolicy(ctx context.Context, website string, policy hc.Policy, actor, user string) (*humancheck.StoredHumanCheckPolicy, error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	if _, ok := s.core.Sites.View().Website(website); !ok {
		return nil, errUnknownWebsite
	}
	now := time.Now().UTC()
	policy.Website = website
	if policy.Mode == "" {
		policy.Mode = hc.ModeOff
	}
	if err := policy.CheckShape(now); err != nil {
		return nil, err
	}
	next := s.Current().clone()
	stored := &humancheck.StoredHumanCheckPolicy{Policy: policy, UpdatedAt: now, Actor: actor, User: user}
	old := next.Entries[website]
	next.Entries[website] = stored
	if err := s.storeAndPutInForce(ctx, next, auditlog.One("human_check.set", website, website, auditedPolicy(old), auditedPolicy(stored))); err != nil {
		return nil, err
	}
	return stored, nil
}

func (s *HumanCheckService) RemovePolicy(ctx context.Context, website string) error {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	next := s.Current().clone()
	old := next.Entries[website]
	delete(next.Entries, website)
	return s.storeAndPutInForce(ctx, next, auditlog.One("human_check.remove", website, website, auditedPolicy(old), nil))
}

// storeAndPutInForce writes next to schild.db with the audit entries of the change first.
// Called with changeLock held.
func (s *HumanCheckService) storeAndPutInForce(ctx context.Context, next *PersistentHumanCheckState, auditEntries func(o auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.core.Audit.Change(ctx, auditEntries, func(ctx context.Context) error { return s.core.Store.Put(ctx, StoreKey, raw) }); err != nil {
		return err
	}
	s.HumanCheckState.PutInForce(next)
	return nil
}

// SharedValues are the policies of all websites and the keys behind the
// cookies, so a visitor who passed on one node passes on the next.
func (s *HumanCheckService) SharedValues() []cluster.SharedValue {
	return for_cluster.SharedValues(StoreKey, s)
}

// TakeHumanCheck takes the browser check of the group in place of the stored one:
// old is what this node holds, value what the group has.
func (s *HumanCheckService) TakeHumanCheck(ctx context.Context, old, value []byte) error {
	if len(value) == 0 {
		return nil // a node always has its own keys
	}
	shared := NewPersistentHumanCheckState(time.Now().UTC())
	if err := json.Unmarshal(value, shared); err != nil {
		return err
	}
	if shared.Entries == nil {
		shared.Entries = map[string]*humancheck.StoredHumanCheckPolicy{}
	}
	if len(shared.ChallengeKey) == 0 || len(shared.ClearanceKey) == 0 {
		return errors.New("browser check of the group without keys")
	}
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	if err := s.core.Store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	s.HumanCheckState.PutInForce(shared)
	return nil
}

// GroupJobs looks at the keys every hour and rotates them when they are older
// than a day.
func (s *HumanCheckService) GroupJobs() []jobs.GroupJob {
	return []jobs.GroupJob{{Name: keyRotationJob,
		Schedule: func() jobs.Schedule {
			d := lookAtKeysEvery()
			if d <= 0 {
				return jobs.Schedule{}
			}
			return jobs.Schedule{Every: d, Grace: 10 * time.Minute}
		},
		Run: func(ctx context.Context, _ *jobs.Run) error { return s.rotateKeys(ctx) }}}
}

// rotateKeys gives the browser check new keys when the ones in use are older
// than a day. In a group one node does it for all: the keys travel with the
// settings, the keys before stay valid next to the new ones, so no visitor is
// asked again because of a rotation.
func (s *HumanCheckService) rotateKeys(ctx context.Context) error {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	now := time.Now().UTC()
	current := s.Current()
	if now.Sub(current.KeysRotatedAt) < keyRotationInterval {
		return nil
	}
	next := current.clone()
	next.rotateKeys(now)
	if err := s.storeAndPutInForce(ctx, next, nil); err != nil {
		return err
	}
	s.core.Log.Info("browser check: keys rotated for the group")
	return nil
}

func lookAtKeysEvery() time.Duration {
	switch ns := KeysLookNS.Load(); {
	case ns < 0:
		return 0
	case ns > 0:
		return time.Duration(ns)
	default:
		return time.Hour
	}
}

// auditedPolicy is what human_check.set and human_check.remove record of a
// policy.
func auditedPolicy(stored *humancheck.StoredHumanCheckPolicy) map[string]any {
	if stored == nil {
		return nil
	}
	audited := auditlog.AsMap(stored.Policy)
	delete(audited, "website")
	return audited
}

var (
	_ modules.SchildService                = (*HumanCheckService)(nil)
	_ modules.HasWebsiteSettings           = (*HumanCheckService)(nil)
	_ humancheck.HumanCheckPolicies        = (*HumanCheckService)(nil)
	_ dashboard.ProvidesDashboardEndpoints = (*HumanCheckService)(nil)
	_ cluster.HasSharedValues              = (*HumanCheckService)(nil)
	_ jobs.HasGroupJobs                    = (*HumanCheckService)(nil)
)
