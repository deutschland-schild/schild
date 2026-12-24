package impl

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/for_integration_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// BlockedAddressesService are the blocks of one config: the changes, which it stores. The
// blocks in force are in BlockedAddressesState.
type BlockedAddressesService struct {
	*BlockedAddressesState

	// dependencies
	core  modules.SchildCore
	store *store.Store // of Connect
}

// StoreKey is the row of schild.db, a list of blocked_addresses.BlockedAddress.
const StoreKey = "website_blocks_v1"

func NewBlockedAddressesService(core modules.SchildCore, state *BlockedAddressesState) *BlockedAddressesService {
	return &BlockedAddressesService{BlockedAddressesState: state, core: core}
}

// Connect finds the storage, which has the stored blocks.
func (s *BlockedAddressesService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.store = found.Database()
	return nil
}

// Load puts the stored blocks in force. The gateway also starts when it cannot read them. At
// a reload the state has them already.
func (s *BlockedAddressesService) Load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	s.loaded = true
	s.putStoredInForce(ctx)
	return nil
}

func (*BlockedAddressesService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*BlockedAddressesService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start has nothing to do: no work runs in the background.
func (*BlockedAddressesService) Start() {}

func (*BlockedAddressesService) Stop() {}

func (s *BlockedAddressesService) IntegrationEndpoints() []integrationapi.Endpoint {
	return for_integration_api.Endpoints(s)
}

func (s *BlockedAddressesService) SharedValues() []cluster.SharedValue {
	return for_cluster.SharedValues(StoreKey, s)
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

func (s *BlockedAddressesService) BlockedFor(ctx context.Context, website string) []blocked_addresses.BlockedAddress {
	now := time.Now().UTC()
	var out []blocked_addresses.BlockedAddress
	for _, b := range s.inForce.Load().stored {
		if b.Website == website && !b.Expired(now) {
			out = append(out, b)
		}
	}
	return out
}

func (s *BlockedAddressesService) Block(ctx context.Context, b blocked_addresses.BlockedAddress, d time.Duration) (blocked_addresses.BlockedAddress, error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	list, err := storedBlocks(ctx, s.store)
	if err != nil {
		return blocked_addresses.BlockedAddress{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	kept := make([]blocked_addresses.BlockedAddress, 0, len(list)+1)
	count := 0
	for _, x := range list {
		if x.Expired(now) {
			continue
		}
		kept = append(kept, x)
		if x.Website == b.Website && x.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxBlocksPerWebsite {
		return blocked_addresses.BlockedAddress{}, blocked_addresses.ErrTooManyBlocks
	}
	b.ID, b.SetBy, b.Since, b.Until = "wb_"+msg.NewID()[:12], contractapi.SetByIntegration, now, now.Add(d)
	kept = append(kept, b)
	err = s.storeAndPutInForce(ctx, kept, auditlog.One("block.set", b.ID, b.Website, nil, map[string]any{
		"client":     clientOf(b),
		"duration_s": int(d / time.Second),
		"until":      b.Until.Format(time.RFC3339),
		"effect":     "website_block",
	}))
	if err != nil {
		return blocked_addresses.BlockedAddress{}, err
	}
	return b, nil
}

func (s *BlockedAddressesService) Unblock(ctx context.Context, website, id string) (found, own bool, err error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	list, err := storedBlocks(ctx, s.store)
	if err != nil {
		return false, false, err
	}
	now := time.Now().UTC()
	i := slices.IndexFunc(list, func(b blocked_addresses.BlockedAddress) bool {
		return b.ID == id && b.Website == website && !b.Expired(now)
	})
	if i < 0 {
		return false, false, nil
	}
	old := list[i]
	if old.SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	return true, true, s.storeAndPutInForce(ctx, slices.Delete(list, i, i+1), auditlog.One("block.lift", old.ID, website,
		map[string]any{"client": clientOf(old), "until": old.Until.Format(time.RFC3339)}, nil))
}

// storeAndPutInForce stores list with its audit entry first.
// Called with changeLock held.
func (s *BlockedAddressesService) storeAndPutInForce(ctx context.Context, list []blocked_addresses.BlockedAddress, entry func(auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := s.core.Audit.Change(ctx, entry, func(ctx context.Context) error { return s.store.Put(ctx, StoreKey, raw) }); err != nil {
		return err
	}
	s.PutInForce(list)
	return nil
}

func (s *BlockedAddressesService) putStoredInForce(ctx context.Context) {
	list, err := storedBlocks(ctx, s.store)
	if err != nil {
		s.core.Log.Warn("website blocks unreadable", "err", err)
		return
	}
	s.PutInForce(list)
}

func clientOf(b blocked_addresses.BlockedAddress) string {
	if b.IP != "" {
		return b.IP
	}
	return b.CIDR
}

// storedBlocks reads the list a change starts from: another node of the
// group may have changed it.
func storedBlocks(ctx context.Context, st *store.Store) ([]blocked_addresses.BlockedAddress, error) {
	raw, err := st.Get(ctx, StoreKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []blocked_addresses.BlockedAddress
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

var (
	_ modules.SchildService                       = (*BlockedAddressesService)(nil)
	_ modules.ConnectsToOthers                    = (*BlockedAddressesService)(nil)
	_ modules.LoadsStoredState                    = (*BlockedAddressesService)(nil)
	_ blocked_addresses.BlockedAddresses          = (*BlockedAddressesService)(nil)
	_ cluster.HasSharedValues                     = (*BlockedAddressesService)(nil)
	_ integrationapi.ProvidesIntegrationEndpoints = (*BlockedAddressesService)(nil)
)
