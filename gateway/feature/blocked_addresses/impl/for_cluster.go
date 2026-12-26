package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedValues are the blocks, each an entry of its own, so two gateways that change
// different ones both keep their change.
func (s *BlockedAddressesService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: StoreKey, ListID: "id", Take: s.TakeBlocks}}
}

// TakeBlocks takes the blocks of the group in place of the stored ones.
func (s *BlockedAddressesService) TakeBlocks(ctx context.Context, old, value []byte) error {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	if err := s.store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	s.putStoredInForce(ctx)
	return nil
}
