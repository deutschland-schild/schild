package app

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
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

const websiteBlocksKey = "website_blocks_v1"

var errBlockCap = errors.New("website holds the maximum number of manual blocks")

// --------------------------------------------------------- website blocks

func (a *App) readWebsiteBlocks(ctx context.Context) ([]behaviour.WebsiteBlock, error) {
	raw, err := a.Store.Get(ctx, websiteBlocksKey)
	if errors.Is(err, store.ErrNotFound) || len(raw) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []behaviour.WebsiteBlock
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (a *App) reloadWebsiteBlocks(ctx context.Context) {
	if a.SiteBlocks == nil {
		return
	}
	list, err := a.readWebsiteBlocks(ctx)
	if err != nil {
		a.log.Warn("website blocks unreadable", "err", err)
		return
	}
	a.SiteBlocks.Set(list)
}

func (a *App) takeWebsiteBlocks(ctx context.Context, old, v []byte) error {
	a.siteBlockMu.Lock()
	defer a.siteBlockMu.Unlock()
	if err := a.Store.Swap(ctx, websiteBlocksKey, old, v); err != nil {
		return err
	}
	a.reloadWebsiteBlocks(ctx)
	return nil
}

func (a *App) portalBlocksList(ctx context.Context, website string) []behaviour.WebsiteBlock {
	list, err := a.readWebsiteBlocks(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []behaviour.WebsiteBlock
	for _, b := range list {
		if b.Website == website && !b.Expired(now) {
			out = append(out, b)
		}
	}
	return out
}

func (a *App) portalBlockCreate(ctx context.Context, website, ip, cidr, reason string, dur time.Duration, keyID, keyLabel, actor string) (behaviour.WebsiteBlock, error) {
	a.siteBlockMu.Lock()
	defer a.siteBlockMu.Unlock()

	list, err := a.readWebsiteBlocks(ctx)
	if err != nil {
		return behaviour.WebsiteBlock{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	kept := make([]behaviour.WebsiteBlock, 0, len(list)+1)
	count := 0
	for _, b := range list {
		if b.Expired(now) {
			continue
		}
		kept = append(kept, b)
		if b.Website == website && b.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxBlocksPerWebsite {
		return behaviour.WebsiteBlock{}, errBlockCap
	}
	blk := behaviour.WebsiteBlock{
		ID:         "wb_" + msg.NewID()[:12],
		Website:    website,
		IP:         ip,
		CIDR:       cidr,
		Reason:     reason,
		Since:      now,
		Until:      now.Add(dur),
		SetBy:      contractapi.SetByIntegration,
		TokenID:    keyID,
		TokenLabel: keyLabel,
		Actor:      actor,
	}
	kept = append(kept, blk)
	raw, err := json.Marshal(kept)
	if err != nil {
		return behaviour.WebsiteBlock{}, err
	}
	clientVal := blk.IP
	if clientVal == "" {
		clientVal = blk.CIDR
	}
	after := map[string]any{
		"client":     clientVal,
		"duration_s": int(dur / time.Second),
		"until":      blk.Until.Format(time.RFC3339),
		"effect":     "website_block",
	}
	if err := a.putAudited(ctx, websiteBlocksKey, raw, one("block.set", blk.ID, website, nil, after)); err != nil {
		return behaviour.WebsiteBlock{}, err
	}
	a.SiteBlocks.Set(kept)
	return blk, nil
}

func (a *App) portalBlockRemove(ctx context.Context, website, id string) (found, own bool, err error) {
	a.siteBlockMu.Lock()
	defer a.siteBlockMu.Unlock()

	list, err := a.readWebsiteBlocks(ctx)
	if err != nil {
		return false, false, err
	}
	now := time.Now().UTC()
	idx := -1
	for i, b := range list {
		if b.ID == id && b.Website == website && !b.Expired(now) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, false, nil
	}
	old := list[idx]
	if old.SetBy != contractapi.SetByIntegration {
		return true, false, nil
	}
	next := slices.Delete(list, idx, idx+1)
	raw, err := json.Marshal(next)
	if err != nil {
		return true, true, err
	}
	clientVal := old.IP
	if clientVal == "" {
		clientVal = old.CIDR
	}
	before := map[string]any{"client": clientVal, "until": old.Until.Format(time.RFC3339)}
	if err := a.putAudited(ctx, websiteBlocksKey, raw, one("block.lift", old.ID, website, before, nil)); err != nil {
		return true, true, err
	}
	a.SiteBlocks.Set(next)
	return true, true, nil
}

// portalBlockRelease releases an active automatic block whose incident belongs
// to website. Returns found=false if the incident does not exist or belongs to
// another website (isolation). A block a person or an agent set is not
// released here: released=false, and the block stands.
//
// The lift and its audit entry are one change, written before the block
// ends: a node of a group notes the lift for the group in the same
// transaction (store/outbox.go), and when the entry cannot be written the
// block keeps running. The reason travels in the origin of ctx.
func (a *App) portalBlockRelease(ctx context.Context, website, incident, _ string) (found, released bool, err error) {
	inc, err := a.Store.GetIncident(ctx, incident)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	// Verify the incident belongs to this website via its event.
	ev, err := a.Store.GetEvent(ctx, inc.EventID)
	if err != nil || ev.Site != website {
		return false, false, nil
	}
	// Check if the block runs, on this node or in the group.
	if a.Behaviour == nil {
		return true, false, nil
	}
	held := a.groupHolds(incident)
	if !held && !a.Behaviour.IncidentRunning(incident) {
		return true, false, nil
	}
	// Only automatic blocks can be released via blocks:release.
	sources := inc.Sources
	if key, ok := a.Behaviour.IncidentKey(incident); ok {
		if run, ok := a.Behaviour.ActiveBlock(key.Addr()); ok && run.Incident == incident {
			sources = append(slices.Clone(sources), behaviour.BlockSource(run.Scenario))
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
	err = a.writeAudited(ctx, one("block.lift", incident, website, map[string]any{"client": client}, nil), func(ctx context.Context) error {
		return a.Store.NoteLifts(ctx, now, incident)
	})
	if err != nil {
		return true, false, err
	}
	// In a group the lift counts also when no block ended on this node: the
	// group held the block, and the lift ends it where it runs.
	return true, a.endIncident(incident) || held, nil
}

// automaticBlock reports whether the decision sources of an incident name a
// block of a scenario and no block a person or an agent set. The sources
// decide, not the reason: the reason is text for a reader.
func automaticBlock(sources []string) bool {
	automatic := false
	for _, s := range sources {
		if strings.HasPrefix(s, behaviour.AgentSource) || s == behaviour.DashboardSource {
			return false
		}
		automatic = automatic || strings.HasPrefix(s, "behaviour:")
	}
	return automatic
}
