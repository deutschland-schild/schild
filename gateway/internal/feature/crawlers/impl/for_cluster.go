package impl

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

// SharedValues are the policies of all websites. Each website is an entry of its own, so two
// gateways that change different ones both keep their change.
func (s *CrawlersService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: StoreKey, Depth: 2, Take: s.TakePolicies}}
}

// TakePolicies takes the policies of the group in place of the stored ones: old is what
// this node holds, shared what the group has.
func (s *CrawlersService) TakePolicies(ctx context.Context, old, shared []byte) error {
	policies := NewPersistentCrawlersState()
	if len(shared) > 0 {
		if err := json.Unmarshal(shared, policies); err != nil {
			return err
		}
	}
	if policies.Entries == nil {
		policies.Entries = map[string]*crawlers.StoredPolicy{}
	}
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	if err := s.store.Swap(ctx, StoreKey, old, shared); err != nil {
		return err
	}
	s.ReplacePolicies(policies)
	return nil
}
