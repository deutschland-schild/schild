package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/registry"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/rule_exceptions"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// GroupExchanges hand on the index of the hub one gateway downloaded, and build the rules
// again that did not build with what the group sent.
func (s *WAFService) GroupExchanges() []cluster.GroupExchange {
	return []cluster.GroupExchange{s.hubExchange.GroupExchange(), s.rulesOfGroup.GroupExchange()}
}

func (s *WAFService) FollowedKeys() []cluster.FollowedKey { return s.hubExchange.FollowedKeys() }

// SharedTables are the rules that were switched off, and why. The rules are built again from
// what is stored.
func (s *WAFService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "rule_decisions", Taken: s.rulesOfGroup.Build}}
}

// SharedValues are what people changed of the settings, who did, and the rule exceptions.
func (s *WAFService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: waf.RuntimeConfigKey, Depth: 2, Take: s.takeSettingsOfGroup}, {Key: registry.RuleOwnersKey, Depth: 1},
		{Key: rule_exceptions.RuleExceptionsKey, NameItem: rule_exceptions.NameExceptionGrant, Take: func(ctx context.Context, old, shared []byte) error {
			return s.TakeExceptionsOfGroup(ctx, old, shared) // the exceptions are there once the rules are loaded
		}}}
}

// takeSettingsOfGroup stores the settings of the group in place of old. States and settings of
// the CRS need the rules built again.
func (s *WAFService) takeSettingsOfGroup(ctx context.Context, old, shared []byte) error {
	differs, err := s.TakeShared(ctx, old, shared)
	if err != nil {
		return fmt.Errorf("the settings of the rules of the group do not fit this node: %w", err)
	}
	if differs {
		s.rulesOfGroup.Build(ctx)
	}
	return nil
}

// hubResetKey holds when the hub rules were last reset to the image
// snapshot, on any node of the group.
const hubResetKey = "crowdsec_hub_reset_v1"

const (
	tellHub     = "hub"
	askHubIndex = "hub_index"
	// hubAnnounce is how often a node says again which index it runs; a
	// change is said within hubLook.
	hubAnnounce = 30 * time.Second
	hubLook     = 2 * time.Second
)

// HubExchange lets the group of ADR-0010 run one set of CrowdSec Hub rules. Every node
// may download the hub index; the node that took a new one says so, and the
// others fetch it from that node and take it through their own update
// (waf_crowdsec/share.go): the same checks as for a download, under the time of the
// first download. The rules are then the same on every node, first seen at
// the same moment, and none waits for its own daily check.
//
// Own rules (rules.d) are files of the deployment and are not shared (ADR-0010).
//
// It lies next to the rules and outlives a reload with them, so two configs never take an
// index at once.
type HubExchange struct {
	// dependencies
	log *slog.Logger
	// from Use
	hub   HubOfGroup
	store *store.Store

	// state
	taking atomic.Bool
	last   string // the digest announced last, and when; Round alone uses both
	said   time.Time
}

// HubOfGroup is what a group of gateways needs of the source of the hub rules,
// so that every node runs the same set (ADR-0010).
type HubOfGroup interface {
	SharedIndex() (ruleset.IndexInfo, []byte, bool)
	WantsIndex(ruleset.IndexInfo) bool
	TakeIndex(ctx context.Context, in ruleset.IndexInfo, gz []byte) error
	// SetOnReset and ResetOfGroup make a reset hold for the group.
	SetOnReset(func(at time.Time))
	ResetOfGroup(ctx context.Context, at time.Time) error
}

func NewHubExchange(log *slog.Logger) *HubExchange { return &HubExchange{log: log} }

// Use names the source of the hub rules and the storage. The group takes the exchange when
// the modules connect, and the rules exist only once they are loaded. Called before the
// group starts.
func (h *HubExchange) Use(hub HubOfGroup, st *store.Store) { h.hub, h.store = hub, st }

func (h *HubExchange) GroupExchange() cluster.GroupExchange {
	return cluster.GroupExchange{
		Name:  "cluster-hub",
		Begin: h.begin,
		Answers: map[string]func(context.Context, string, []byte) ([]byte, error){
			askHubIndex: h.answer,
		},
		Hears: map[string]func(context.Context, cluster.OtherGateways, string, []byte){
			tellHub: h.hear,
		},
		Every: hubLook,
		Round: h.round,
	}
}

// FollowedKeys are the resets of the rules. A reset holds for the group: the node that was
// reset writes when under a key of the store, which is shared like every other, and each node
// that takes it resets too (waf_crowdsec/share.go).
func (h *HubExchange) FollowedKeys() []cluster.FollowedKey {
	return []cluster.FollowedKey{{Key: hubResetKey, Follow: h.followReset}}
}

func (h *HubExchange) begin(ctx context.Context, _ cluster.OtherGateways) {
	h.hub.SetOnReset(func(at time.Time) {
		if err := h.store.Put(context.Background(), hubResetKey, []byte(at.UTC().Format(time.RFC3339))); err != nil {
			h.log.Warn("cluster: the reset of the hub rules was not noted for the group; it holds on this node", "err", err)
		}
	})
	if v, err := h.store.Get(ctx, hubResetKey); err == nil {
		h.followReset(ctx, v)
	}
}

func (h *HubExchange) followReset(ctx context.Context, v []byte) {
	at, err := time.Parse(time.RFC3339, string(v))
	if err != nil {
		return
	}
	if err := h.hub.ResetOfGroup(ctx, at); err != nil {
		h.log.Warn("cluster: the hub rules were reset on another node; this node could not follow", "err", err)
	}
}

func (h *HubExchange) answer(_ context.Context, _ string, question []byte) ([]byte, error) {
	var q ruleset.IndexInfo
	if err := json.Unmarshal(question, &q); err != nil {
		return nil, err
	}
	info, gz, ok := h.hub.SharedIndex()
	if !ok || info.Digest != q.Digest {
		return []byte{}, nil // it moved on; the asker hears of the new one
	}
	return gz, nil
}

func (h *HubExchange) hear(ctx context.Context, others cluster.OtherGateways, from string, message []byte) {
	var in ruleset.IndexInfo
	if json.Unmarshal(message, &in) != nil || !h.hub.WantsIndex(in) {
		return
	}
	// One at a time, and not in the goroutine of the mesh: taking an
	// index measures its cost and builds the rules.
	if !h.taking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer h.taking.Store(false)
		h.take(ctx, others, from, in)
	}()
}

func (h *HubExchange) take(ctx context.Context, others cluster.OtherGateways, from string, in ruleset.IndexInfo) {
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	q, _ := json.Marshal(in)
	gz, err := others.Ask(actx, from, askHubIndex, q)
	cancel()
	if err != nil || len(gz) == 0 {
		return
	}
	if err := h.hub.TakeIndex(ctx, in, gz); err != nil {
		ratelog.Warn(h.log, "cluster: hub rules of another node not taken, this node keeps its own and asks the hub itself", "from", others.PeerName(from), "err", err)
		return
	}
	h.log.Info("cluster: took the hub rules another node downloaded", "from", others.PeerName(from), "index", in.Digest)
}

func (h *HubExchange) round(ctx context.Context, others cluster.OtherGateways) {
	info, _, ok := h.hub.SharedIndex()
	if !ok || others.Removed() {
		return
	}
	if info.Digest == h.last && time.Since(h.said) < hubAnnounce {
		return
	}
	body, err := json.Marshal(info)
	if err != nil {
		return
	}
	h.last, h.said = info.Digest, time.Now()
	others.Tell(ctx, tellHub, body)
}

var _ cluster.ProvidesFollowedKeys = (*HubExchange)(nil)
