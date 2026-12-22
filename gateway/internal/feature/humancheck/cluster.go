package humancheck

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

var (
	_ modules.HasSharedValues = (*Service)(nil)
	_ modules.HasGroupJobs    = (*Service)(nil)
)

// SharedValues are the policies of all websites and the keys behind the
// cookies, so a visitor who passed on one node passes on the next.
func (s *Service) SharedValues() []modules.SharedValue {
	return []modules.SharedValue{{Key: StoreKey, Depth: 2, Take: s.takeShared, OnceForGroup: true}}
}

// takeShared takes the browser check of the group in place of the stored one:
// old is what this node holds, v what the group has.
func (s *Service) takeShared(ctx context.Context, old, v []byte) error {
	if len(v) == 0 {
		return nil // a node always has its own keys
	}
	st := NewPersistentHumanCheckState(time.Now().UTC())
	if err := json.Unmarshal(v, st); err != nil {
		return err
	}
	if st.Entries == nil {
		st.Entries = map[string]*Entry{}
	}
	if len(st.ChallengeKey) == 0 || len(st.ClearanceKey) == 0 {
		return errors.New("browser check of the group without keys")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.core.Store.Swap(ctx, StoreKey, old, v); err != nil {
		return err
	}
	s.HumanCheckState.Store(st)
	return nil
}

// jobKeys is the group's task of rotating the keys of the browser check.
const jobKeys = "human_check_keys"

// GroupJobs looks at the keys every hour and rotates them when they are older
// than a day.
func (s *Service) GroupJobs() []modules.GroupJob {
	return []modules.GroupJob{{Name: jobKeys,
		Schedule: func() jobs.Schedule {
			d := keysLook()
			if d <= 0 {
				return jobs.Schedule{}
			}
			return jobs.Schedule{Every: d, Grace: 10 * time.Minute}
		},
		Run: func(ctx context.Context, _ *jobs.Run) error { return s.rotateKeys(ctx) }}}
}

// KeysLookNS is how often the age of the keys is looked at, in nanoseconds: 0
// is every hour, less than 0 is never. Only tests set it.
var KeysLookNS atomic.Int64

func keysLook() time.Duration {
	switch ns := KeysLookNS.Load(); {
	case ns < 0:
		return 0
	case ns > 0:
		return time.Duration(ns)
	default:
		return time.Hour
	}
}

// rotateKeys gives the browser check new keys when the ones in use are older
// than a day. In a group one node does it for all: the keys travel with the
// settings, the keys before stay valid next to the new ones, so no visitor is
// asked again because of a rotation.
func (s *Service) rotateKeys(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	cur := s.Current()
	if now.Sub(cur.KeysRotatedAt) < KeyRotationInterval {
		return nil
	}
	next := cur.Clone()
	next.RotateKeys(now)
	if err := s.store(ctx, next, nil); err != nil {
		return err
	}
	s.core.Log.Info("browser check: keys rotated for the group")
	return nil
}
