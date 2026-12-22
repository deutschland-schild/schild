package crawlers

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// SharedValues are the policies of all websites.
func (s *Service) SharedValues() []modules.SharedValue {
	return []modules.SharedValue{{Key: StoreKey, Depth: 2, Take: s.takeShared}}
}

// takeShared takes the policies of the group in place of the stored ones: old
// is what this node holds, v what the group has.
func (s *Service) takeShared(ctx context.Context, old, v []byte) error {
	st := NewPersistentCrawlersState()
	if len(v) > 0 {
		if err := json.Unmarshal(v, st); err != nil {
			return err
		}
	}
	if st.Entries == nil {
		st.Entries = map[string]*Entry{}
	}
	s.changes.Lock()
	defer s.changes.Unlock()
	if err := s.core.Store.Swap(ctx, StoreKey, old, v); err != nil {
		return err
	}
	s.Set(st)
	return nil
}

var _ modules.HasSharedValues = (*Service)(nil)
