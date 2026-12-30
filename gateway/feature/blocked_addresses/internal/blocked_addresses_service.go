package internal

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// BlockedAddressesService are the blocks of one config: the changes, which it stores. The
// blocks in force are in BlockedAddressesState.
type BlockedAddressesService struct {
	*BlockedAddressesState

	// dependencies
	core  modules.SchildCore
	store *store.Store       // of Connect
	audit audit_log.AuditLog // of Connect
}

// StoreKey is the row of schild.db, a list of BlockedAddress.
const StoreKey = "website_blocks_v1"

func NewBlockedAddressesService(core modules.SchildCore, state *BlockedAddressesState) *BlockedAddressesService {
	return &BlockedAddressesService{BlockedAddressesState: state, core: core}
}

// Connect finds the storage, which has the stored blocks.
func (s *BlockedAddressesService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	s.store = found.Database()
	s.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.store))
	return err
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

// BlockedFor are the blocks of a website that are not over.
func (s *BlockedAddressesService) BlockedFor(ctx context.Context, website string) []BlockedAddress {
	now := time.Now().UTC()
	var out []BlockedAddress
	for _, b := range s.inForce.Load().stored {
		if b.Website == website && !b.Expired(now) {
			out = append(out, b)
		}
	}
	return out
}

// errTooManyBlocks refuses a further block for a website.
var errTooManyBlocks = errors.New("website holds the maximum number of manual blocks")

// Block stores b for d from now on, and returns it with its id and its times. errTooManyBlocks:
// the website has the most it may have.
func (s *BlockedAddressesService) Block(ctx context.Context, b BlockedAddress, d time.Duration) (BlockedAddress, error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	list, err := storedBlocks(ctx, s.store)
	if err != nil {
		return BlockedAddress{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	kept := make([]BlockedAddress, 0, len(list)+1)
	count := 0
	for _, x := range list {
		if x.Expired(now) {
			continue
		}
		kept = append(kept, x)
		if x.Website == b.Website && x.SetBy == author.Integration {
			count++
		}
	}
	if count >= contract.MaxBlocksPerWebsite {
		return BlockedAddress{}, errTooManyBlocks
	}
	b.ID, b.SetBy, b.Since, b.Until = "wb_"+msg.NewID()[:12], author.Integration, now, now.Add(d)
	kept = append(kept, b)
	err = s.storeAndPutInForce(ctx, kept, audit_log.One("block.set", b.ID, b.Website, nil, map[string]any{
		"client":     clientOf(b),
		"duration_s": int(d / time.Second),
		"until":      b.Until.Format(time.RFC3339),
		"effect":     "website_block",
	}))
	if err != nil {
		return BlockedAddress{}, err
	}
	return b, nil
}

// Unblock removes a block that a portal set, and leaves any other.
func (s *BlockedAddressesService) Unblock(ctx context.Context, website, id string) (contract.Removal, error) {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	list, err := storedBlocks(ctx, s.store)
	if err != nil {
		return contract.NotFound, err
	}
	now := time.Now().UTC()
	i := slices.IndexFunc(list, func(b BlockedAddress) bool {
		return b.ID == id && b.Website == website && !b.Expired(now)
	})
	if i < 0 {
		return contract.NotFound, nil
	}
	old := list[i]
	if old.SetBy != author.Integration {
		return contract.NotOwn, nil
	}
	return contract.Removed, s.storeAndPutInForce(ctx, slices.Delete(list, i, i+1), audit_log.One("block.lift", old.ID, website,
		map[string]any{"client": clientOf(old), "until": old.Until.Format(time.RFC3339)}, nil))
}

// storeAndPutInForce stores list with its audit entry first.
// Called with changeLock held.
func (s *BlockedAddressesService) storeAndPutInForce(ctx context.Context, list []BlockedAddress, entry func(audit_log.Origin) []audit_log.AuditEntry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := s.audit.Change(ctx, entry, func(ctx context.Context) error { return s.store.Put(ctx, StoreKey, raw) }); err != nil {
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

func clientOf(b BlockedAddress) string {
	if b.IP != "" {
		return b.IP
	}
	return b.CIDR
}

// storedBlocks reads the list a change starts from: another node of the
// group may have changed it.
func storedBlocks(ctx context.Context, st *store.Store) ([]BlockedAddress, error) {
	raw, err := st.Get(ctx, StoreKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []BlockedAddress
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

var (
	_ modules.SchildService                        = (*BlockedAddressesService)(nil)
	_ modules.ConnectsToOthers                     = (*BlockedAddressesService)(nil)
	_ modules.LoadsStoredState                     = (*BlockedAddressesService)(nil)
	_ blocked_addresses.CalledFromHotPath          = (*BlockedAddressesService)(nil)
	_ cluster.ProvidesSharedValues                 = (*BlockedAddressesService)(nil)
	_ integration_api.ProvidesIntegrationEndpoints = (*BlockedAddressesService)(nil)
)
