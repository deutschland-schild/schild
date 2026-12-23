package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// websiteBlocksKey is the key of the blocks for one website in schild.db, a
// list of behaviour.WebsiteBlock.
const websiteBlocksKey = "website_blocks_v1"

// storedWebsiteBlocks reads the list a change starts from: another node of the
// group may have changed it.
func storedWebsiteBlocks(ctx context.Context, st *store.Store) ([]behaviour.WebsiteBlock, error) {
	raw, err := st.Get(ctx, websiteBlocksKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Not an empty list: the next change would store it over the real one.
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var list []behaviour.WebsiteBlock
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// SharedValues shares the changed settings and the blocks for one website with the group.
func (m *BehaviourService) SharedValues() []cluster.SharedValue {
	return append(m.sharedSettings(), cluster.SharedValue{Key: websiteBlocksKey, ListID: "id", Take: func(ctx context.Context, old, value []byte) error {
		m.websites.mu.Lock()
		defer m.websites.mu.Unlock()
		if err := m.core.Store.Swap(ctx, websiteBlocksKey, old, value); err != nil {
			return err
		}
		m.loadWebsiteBlocks(ctx)
		return nil
	}})
}

// loadWebsiteBlocks puts the stored list in force.
func (s *BehaviourState) loadWebsiteBlocks(ctx context.Context) {
	list, err := storedWebsiteBlocks(ctx, s.kept.store)
	if err != nil {
		s.kept.log.Warn("website blocks unreadable", "err", err)
		return
	}
	s.websites.Set(list)
}

func (m *BehaviourService) BlocksOfWebsite(ctx context.Context, website string) []behaviour.WebsiteBlock {
	now := time.Now().UTC()
	var out []behaviour.WebsiteBlock
	for _, b := range m.websites.Current() {
		if b.Website == website && !b.Expired(now) {
			out = append(out, b)
		}
	}
	return out
}

func (m *BehaviourService) AddWebsiteBlock(ctx context.Context, b behaviour.WebsiteBlock, d time.Duration) (behaviour.WebsiteBlock, error) {
	m.websites.mu.Lock()
	defer m.websites.mu.Unlock()
	list, err := storedWebsiteBlocks(ctx, m.core.Store)
	if err != nil {
		return behaviour.WebsiteBlock{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	kept := make([]behaviour.WebsiteBlock, 0, len(list)+1)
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
		return behaviour.WebsiteBlock{}, behaviour.ErrTooManyBlocks
	}
	b.ID, b.SetBy, b.Since, b.Until = "wb_"+msg.NewID()[:12], contractapi.SetByIntegration, now, now.Add(d)
	kept = append(kept, b)
	err = m.storeWebsiteBlocks(ctx, kept, auditlog.One("block.set", b.ID, b.Website, nil, map[string]any{
		"client":     clientOf(b),
		"duration_s": int(d / time.Second),
		"until":      b.Until.Format(time.RFC3339),
		"effect":     "website_block",
	}))
	if err != nil {
		return behaviour.WebsiteBlock{}, err
	}
	return b, nil
}

func (m *BehaviourService) RemoveWebsiteBlock(ctx context.Context, website, id string) (found, own bool, err error) {
	m.websites.mu.Lock()
	defer m.websites.mu.Unlock()
	list, err := storedWebsiteBlocks(ctx, m.core.Store)
	if err != nil {
		return false, false, err
	}
	now := time.Now().UTC()
	i := slices.IndexFunc(list, func(b behaviour.WebsiteBlock) bool { return b.ID == id && b.Website == website && !b.Expired(now) })
	if i < 0 {
		return false, false, nil
	}
	old := list[i]
	if old.SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	return true, true, m.storeWebsiteBlocks(ctx, slices.Delete(list, i, i+1), auditlog.One("block.lift", old.ID, website,
		map[string]any{"client": clientOf(old), "until": old.Until.Format(time.RFC3339)}, nil))
}

// storeWebsiteBlocks stores list with its audit entry and puts it in force.
// Called with websites.mu held.
func (m *BehaviourService) storeWebsiteBlocks(ctx context.Context, list []behaviour.WebsiteBlock, entry func(auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := m.core.Audit.Change(ctx, entry, func(ctx context.Context) error { return m.core.Store.Put(ctx, websiteBlocksKey, raw) }); err != nil {
		return err
	}
	m.websites.Set(list)
	return nil
}

func clientOf(b behaviour.WebsiteBlock) string {
	if b.IP != "" {
		return b.IP
	}
	return b.CIDR
}

// ReleaseIncident finds nothing when the incident belongs to another website.
//
// The lift and its audit entry are one change, written before the block
// ends: a node of a group notes the lift for the group in the same
// transaction (store/outbox.go), and when the entry cannot be written the
// block keeps running. The reason travels in the origin of ctx.
func (m *BehaviourService) ReleaseIncident(ctx context.Context, website, incident string) (found, released bool, err error) {
	inc, err := m.core.Store.GetIncident(ctx, incident)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	// Verify the incident belongs to this website via its event.
	ev, err := m.core.Store.GetEvent(ctx, inc.EventID)
	if err != nil || ev.Site != website {
		return false, false, nil
	}
	// Check if the block runs, on this node or in the group.
	if _, live := m.OfIncident(incident); !live {
		return true, false, nil
	}
	// Only automatic blocks can be released via blocks:release.
	sources := inc.Sources
	if key, ok := m.Engine.IncidentKey(incident); ok {
		if run, ok := m.Engine.ActiveBlock(key.Addr()); ok && run.Incident == incident {
			sources = append(slices.Clone(sources), run.Source())
		}
	}
	if !automaticBlock(sources) {
		return true, false, nil
	}
	client := inc.IP
	if addr, err := netip.ParseAddr(client); err == nil {
		client = addr.Unmap().String()
	}
	now := time.Now().UTC()
	released, err = m.Lift(incident, func() error {
		return m.core.Audit.Change(ctx, auditlog.One("block.lift", incident, website, map[string]any{"client": client}, nil),
			func(ctx context.Context) error { return m.core.Store.NoteLifts(ctx, now, incident) })
	})
	return true, released, err
}

// automaticBlock reports whether the decision sources of an incident name a
// block of a scenario and no block a person or an agent set. The sources
// decide, not the reason: the reason is text for a reader.
func automaticBlock(sources []string) bool {
	automatic := false
	for _, s := range sources {
		if behaviour.BlockIsManual(s) {
			return false
		}
		automatic = automatic || strings.HasPrefix(s, "behaviour:")
	}
	return automatic
}
