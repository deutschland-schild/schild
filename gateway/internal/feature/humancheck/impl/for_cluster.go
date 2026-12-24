package impl

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// SharedValues are the policies of all websites and the keys behind the cookies. Every gateway
// makes keys at its first start, and a visitor who passed the check at one has to pass at all:
// so one set holds for the group. Each website is an entry of its own.
func (s *HumanCheckService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: StoreKey, Depth: 2, Take: s.TakeHumanCheck, OnceForGroup: true}}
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
	if err := s.store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	s.HumanCheckState.PutInForce(shared)
	return nil
}
