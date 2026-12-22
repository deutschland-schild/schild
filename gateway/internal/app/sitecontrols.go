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
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

const (
	websiteAllowlistKey = "website_allowlist_v1"
	websiteBlocksKey    = "website_blocks_v1"
)

// WebsiteAllowEntry is one website-scoped own IP entry stored in KV (FEAT-04 §5, ADR-0009).
type WebsiteAllowEntry struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Host       string    `json:"host,omitempty"`
	Label      string    `json:"label"`
	Level      string    `json:"level"`   // always allowlist.NoBlock
	Expires    string    `json:"expires"` // "never" or RFC3339
	CreatedAt  time.Time `json:"created_at"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

var (
	errAllowlistCap = errors.New("website holds the maximum number of own IPs")
	errBlockCap     = errors.New("website holds the maximum number of manual blocks")
)

func (a *App) readWebsiteAllow(ctx context.Context) ([]WebsiteAllowEntry, error) {
	raw, err := a.Store.Get(ctx, websiteAllowlistKey)
	if errors.Is(err, store.ErrNotFound) || len(raw) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []WebsiteAllowEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// loadWebsiteAllow converts stored website-scoped own IPs into store.AllowEntry
// records for allowlist.List.Set. Always enforces level no_block.
func (a *App) loadWebsiteAllow(ctx context.Context) []store.AllowEntry {
	list, err := a.readWebsiteAllow(ctx)
	if err != nil {
		a.log.Warn("website allowlist unreadable", "err", err)
		return nil
	}
	now := time.Now().UTC()
	out := make([]store.AllowEntry, 0, len(list))
	for _, e := range list {
		if e.Website == "" {
			continue
		}
		if e.Expires != "" && e.Expires != "never" {
			if t, err := time.Parse(time.RFC3339, e.Expires); err == nil && !now.Before(t) {
				continue
			}
		}
		out = append(out, store.AllowEntry{
			ID:        e.ID,
			Website:   e.Website,
			IP:        e.IP,
			CIDR:      e.CIDR,
			Host:      e.Host,
			Label:     e.Label,
			Level:     allowlist.NoBlock,
			Expires:   e.Expires,
			CreatedAt: e.CreatedAt,
			Source:    e.SetBy,
		})
	}
	return out
}

func (a *App) portalAllowlistList(ctx context.Context, website string) []WebsiteAllowEntry {
	list, err := a.readWebsiteAllow(ctx)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []WebsiteAllowEntry
	for _, e := range list {
		if e.Website != website {
			continue
		}
		if e.Expires != "" && e.Expires != "never" {
			if t, err := time.Parse(time.RFC3339, e.Expires); err == nil && !now.Before(t) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

func (a *App) portalAllowlistAdd(ctx context.Context, website, ip, cidr, host, label, expires, keyID, keyLabel, actor string) (WebsiteAllowEntry, error) {
	a.siteAllowMu.Lock()
	defer a.siteAllowMu.Unlock()

	list, err := a.readWebsiteAllow(ctx)
	if err != nil {
		return WebsiteAllowEntry{}, err
	}
	now := time.Now().UTC()
	// Prune expired entries for this website when checking cap.
	kept := make([]WebsiteAllowEntry, 0, len(list)+1)
	count := 0
	for _, e := range list {
		if e.Expires != "" && e.Expires != "never" {
			if t, err := time.Parse(time.RFC3339, e.Expires); err == nil && !now.Before(t) {
				continue
			}
		}
		kept = append(kept, e)
		if e.Website == website && e.SetBy == contractapi.SetByIntegration {
			count++
		}
	}
	if count >= contract.MaxAllowlistPerWebsite {
		return WebsiteAllowEntry{}, errAllowlistCap
	}
	if expires == "" {
		expires = "never"
	}
	entry := WebsiteAllowEntry{
		ID:         "wa_" + msg.NewID()[:12],
		Website:    website,
		IP:         ip,
		CIDR:       cidr,
		Host:       host,
		Label:      label,
		Level:      allowlist.NoBlock,
		Expires:    expires,
		CreatedAt:  now,
		SetBy:      contractapi.SetByIntegration,
		TokenID:    keyID,
		TokenLabel: keyLabel,
		Actor:      actor,
	}
	kept = append(kept, entry)
	raw, err := json.Marshal(kept)
	if err != nil {
		return WebsiteAllowEntry{}, err
	}
	after := map[string]any{"label": entry.Label, "level": entry.Level, "expires": entry.Expires}
	if entry.IP != "" {
		after["ip"] = entry.IP
	}
	if entry.CIDR != "" {
		after["cidr"] = entry.CIDR
	}
	if entry.Host != "" {
		after["host"] = entry.Host
	}
	if err := a.putAudited(ctx, websiteAllowlistKey, raw, one("allowlist.add", entry.ID, website, nil, after)); err != nil {
		return WebsiteAllowEntry{}, err
	}
	_ = a.ReloadAllow(ctx)
	return entry, nil
}

func (a *App) portalAllowlistRemove(ctx context.Context, website, id string) (found, own bool, err error) {
	a.siteAllowMu.Lock()
	defer a.siteAllowMu.Unlock()

	list, err := a.readWebsiteAllow(ctx)
	if err != nil {
		return false, false, err
	}
	idx := -1
	for i, e := range list {
		if e.ID == id && e.Website == website {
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
	before := map[string]any{"label": old.Label, "level": old.Level, "expires": old.Expires}
	if old.IP != "" {
		before["ip"] = old.IP
	}
	if old.CIDR != "" {
		before["cidr"] = old.CIDR
	}
	if old.Host != "" {
		before["host"] = old.Host
	}
	if err := a.putAudited(ctx, websiteAllowlistKey, raw, one("allowlist.remove", old.ID, website, before, nil)); err != nil {
		return true, true, err
	}
	_ = a.ReloadAllow(ctx)
	return true, true, nil
}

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

func (a *App) takeWebsiteAllow(ctx context.Context, old, v []byte) error {
	a.siteAllowMu.Lock()
	defer a.siteAllowMu.Unlock()
	if err := a.Store.Swap(ctx, websiteAllowlistKey, old, v); err != nil {
		return err
	}
	_ = a.ReloadAllow(ctx)
	return nil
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
