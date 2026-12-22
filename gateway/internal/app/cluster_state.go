package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// The group of ADR-0010: what the dashboard and the agent API set, who
// passes and who may sign in hold on every node.
//
// Each of these things is a value in schild.db (a row of kv, or a small
// table) made of entries: the rows of a list, the single settings of the
// overlay, the policy of one website. Nothing that writes them knows the
// group. A loop cuts every value into its entries (cluster_entries.go),
// compares each with what this node last brought in step with the group,
// and publishes an entry that changed here as a record of its own; an entry
// of another node is put into the value and the value made effective the
// way the start loads it. So a change in the dashboard of one node holds on
// every node within about a second, and none of the many places that store
// a setting had to change.
//
// Two nodes that change different entries of one thing both keep their
// change, also when they could not reach each other meanwhile. Two changes
// of the very same entry settle by the later clock, on every node the same.

type sharedThing struct {
	class, id string
	// codec cuts the value into entries and puts entries back.
	codec entryCodec
	// read returns the value as schild.db holds it; empty: none.
	read func(ctx context.Context) ([]byte, error)
	// write stores a value put together from old (what read returned) and
	// the entries of other nodes, and makes it effective. It stores only
	// when the stored value still is old and returns store.ErrChanged
	// otherwise: a change made on this node between the read and the write
	// (the dashboard, a command on the host) is not written over.
	write func(ctx context.Context, old, v []byte) error
	// hold, when set, is asked before a node hands over a thing it never
	// brought in step with the group: true keeps its entries back for now
	// (holdFirstKeys).
	hold func() bool
	// first names the entries hold is about: those every node makes at its
	// first start.
	first func(entry string) bool
}

func (t sharedThing) key() string { return t.class + "/" + t.id }

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (a *App) kvThing(id string, codec entryCodec, apply func(ctx context.Context, old, v []byte) error) sharedThing {
	return sharedThing{class: contract.ClassSettings, id: id, codec: codec,
		read: func(ctx context.Context) ([]byte, error) {
			v, err := a.Store.Get(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil
			}
			return v, err
		},
		write: func(ctx context.Context, old, v []byte) error {
			if apply != nil {
				return apply(ctx, old, v)
			}
			return a.Store.Swap(ctx, id, old, v)
		}}
}

func (a *App) tableThing(class, id string, pk int, after func(ctx context.Context)) sharedThing {
	return sharedThing{class: class, id: id, codec: tableCodec{pk: pk},
		read: func(ctx context.Context) ([]byte, error) { return a.Store.DumpShared(ctx, id) },
		write: func(ctx context.Context, old, v []byte) error {
			if err := a.Store.SwapShared(ctx, id, old, v); err != nil {
				return err
			}
			if after != nil {
				after(ctx)
			}
			return nil
		}}
}

// sharedThings lists what the group shares as whole values, in the order a
// node takes them at its first sync: settings before what rests on them.
func (a *App) sharedThings() []sharedThing {
	site := objectCodec{depth: 2} // one entry per website, one per other field
	return []sharedThing{
		a.kvThing(dashLimitsKey, listCodec{id: "id"}, a.takeStoredSettings(dashLimitsKey)),
		a.kvThing(overlayKey, objectCodec{depth: 8}, a.takeStoredSettings(overlayKey)),
		a.kvThing(ownersKey, objectCodec{depth: 1}, nil),
		a.kvThing(crawlers.StoreKey, site, a.takeCrawlers),
		a.kvThing(accesslock.StoreKey, site, a.takeAccess),
		a.firstOnce(a.kvThing(humancheck.StoreKey, site, a.takeHumanCheck)),
		a.kvThing(ruleExceptionsKey, exceptionCodec{}, a.takeRuleExceptions),
		a.kvThing(websiteAllowlistKey, listCodec{id: "id"}, a.takeWebsiteAllow),
		a.kvThing(websiteBlocksKey, listCodec{id: "id"}, a.takeWebsiteBlocks),
		sharedThing{
			class: contract.ClassSettings,
			id:    "host_accepted",
			codec: objectCodec{depth: 1},
			read: func(ctx context.Context) ([]byte, error) {
				if a.Hosts == nil || a.Cluster == nil {
					return nil, nil
				}
				return a.Hosts.DumpClusterAccepted(ctx, a.Cluster.ID())
			},
			write: func(ctx context.Context, old, v []byte) error {
				if a.Hosts == nil || a.Cluster == nil {
					return nil
				}
				return a.Hosts.SwapClusterAccepted(ctx, a.Cluster.ID(), old, v)
			},
		},
		// The agent API reads this key at its first call: a node that
		// served agents before it joined names clients its own way until
		// its next start.
		a.kvThing("agent_pseudonym_key_v1", wholeCodec{}, nil),
		a.tableThing(contract.ClassAccess, "allowlist", 1, func(ctx context.Context) {
			_ = a.ReloadAllow(ctx)
			a.dropAllowlistedBlocks()
		}),
		// An exception is the same on every node by all it says.
		a.tableThing(contract.ClassAccess, "ip_exceptions", 4, func(ctx context.Context) {
			if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
				a.Gate.Exceptions.Load(xs)
			}
		}),
		a.tableThing(contract.ClassAccess, "rule_decisions", 3, func(ctx context.Context) {
			a.reloadSharedRules(ctx)
		}),
		a.tableThing(contract.ClassLogins, "users", 1, func(ctx context.Context) {
			if a.Dashboard != nil {
				if err := a.Dashboard.ClearSetup(ctx); err != nil {
					a.log.Warn("cluster: setup code not cleared after taking logins", "err", err)
				}
			}
		}),
		a.tableThing(contract.ClassLogins, "sessions", 1, nil),
		a.tableThing(contract.ClassLogins, "agent_tokens", 1, nil),
	}
}

// The first keys of the browser check are made by every node at its first
// start, and a group needs one set of them. Handed over by every node at
// once, as any other value is, two nodes that enter a new group in the same
// second each publish theirs (third lab measurement, S2). So a node that
// never brought them in step keeps them back: the node that keeps the
// group's tasks (the lowest id among the gateways that reach each other),
// once it has been that for firstKeysSettle, hands its own over, and the
// others take them. A node that waited firstKeysWait without seeing any
// hands its own over all the same: the keeper may be a node of an earlier
// build, or cut off. Until the group's keys are there a node runs with its
// own, so the browser check works on it from its first request; a website
// of a new group has no browser check switched on yet.
var (
	firstKeysSettle = 3 * time.Second
	firstKeysWait   = 10 * time.Second
)

// firstOnce marks a thing as made once for the group (see above).
func (a *App) firstOnce(t sharedThing) sharedThing {
	t.hold = a.holdFirstKeys
	t.first = func(entry string) bool {
		// Not the policy of a website. The map of the policies is an entry
		// of its own while it is empty, and every node makes that one at
		// its first start too: a node that took the keys before it arrived
		// handed over its own.
		path, ok := pathOf(entry)
		return ok && (path[0] != "entries" || len(path) == 1)
	}
	return t
}

// holdFirstKeys reports whether this node keeps back a thing it never
// brought in step. Called with sharedMu held, from the loop of the shared
// things only.
func (a *App) holdFirstKeys() bool {
	node := a.Cluster
	now := time.Now()
	if a.firstKeysSince.IsZero() {
		a.firstKeysSince = now
	}
	_, lead := node.Jobs()
	if !lead.Leads() {
		a.firstKeysLead = time.Time{}
		return now.Sub(a.firstKeysSince) < firstKeysWait
	}
	if a.firstKeysLead.IsZero() {
		a.firstKeysLead = now
	}
	return now.Sub(a.firstKeysLead) < firstKeysSettle
}

// reloadSharedRules runs under sharedMu. Once the store has accepted the
// change, subsequent rounds see identical records. Retry activation separately
// from replication and always rebuild from the latest state.
func (a *App) reloadSharedRules(ctx context.Context) {
	err := a.Repos.Reload(ctx)
	a.Metrics.BaselineProtection.Set(boolf(a.Composer.Config().CRS))
	if err != nil {
		a.sharedRuleRetry = time.Now().Add(sharedSafety)
		ratelog.Error(a.log, "cluster: rule activation failed, retry scheduled", "err", err)
		return
	}
	a.sharedRuleRetry = time.Time{}
}

// takeStoredSettings stores the settings overlay or the dashboard's rate
// limits of another node and applies both, validated with this node's
// schild.yaml as at the start. A value that does not fit this node's file
// is not stored: the node keeps its settings and says so.
func (a *App) takeStoredSettings(id string) func(ctx context.Context, old, v []byte) error {
	return func(ctx context.Context, old, v []byte) error {
		a.mu.Lock()
		ov, dash := a.overlay, a.dashLimits
		switch id {
		case overlayKey:
			ov = map[string]any{}
			if len(v) > 0 {
				if err := json.Unmarshal(v, &ov); err != nil {
					a.mu.Unlock()
					return err
				}
			}
		case dashLimitsKey:
			dash = nil
			if len(v) > 0 {
				if err := json.Unmarshal(v, &dash); err != nil {
					a.mu.Unlock()
					return err
				}
			}
		}
		next, err := a.mergedWith(ov, dash)
		if err != nil {
			a.mu.Unlock()
			return fmt.Errorf("settings of the group do not fit the schild.yaml of this node (config drift): %w", err)
		}
		if err := a.Store.Swap(ctx, id, old, v); err != nil {
			a.mu.Unlock()
			return err
		}
		prev := a.Config()
		a.overlay, a.dashLimits = ov, dash
		a.cfg.Store(next)
		a.applyRuntime(ctx, prev, next)
		a.mu.Unlock()
		// States and CRS settings of the rule repositories need the rules
		// built again; the registry takes its own lock, so after ours.
		if !reflect.DeepEqual(prev.Rules, next.Rules) {
			a.reloadSharedRules(ctx)
		}
		return nil
	}
}

func (a *App) takeCrawlers(ctx context.Context, old, v []byte) error {
	st := crawlers.NewState()
	if len(v) > 0 {
		if err := json.Unmarshal(v, st); err != nil {
			return err
		}
	}
	if st.Entries == nil {
		st.Entries = map[string]*crawlers.Entry{}
	}
	a.crawlersMu.Lock()
	defer a.crawlersMu.Unlock()
	if err := a.Store.Swap(ctx, crawlers.StoreKey, old, v); err != nil {
		return err
	}
	a.Crawlers.Set(st)
	return nil
}

func (a *App) takeAccess(ctx context.Context, old, v []byte) error {
	st := accesslock.NewState()
	if len(v) > 0 {
		if err := json.Unmarshal(v, st); err != nil {
			return err
		}
	}
	if st.Entries == nil {
		st.Entries = map[string]*accesslock.Entry{}
	}
	a.accessMu.Lock()
	defer a.accessMu.Unlock()
	if err := a.Store.Swap(ctx, accesslock.StoreKey, old, v); err != nil {
		return err
	}
	a.Access.Store(st)
	a.writeAccessActive()
	return nil
}

// takeHumanCheck takes the browser check of the group: its policies and the
// keys behind the cookies, so a visitor who passed on one node passes on
// the next.
func (a *App) takeHumanCheck(ctx context.Context, old, v []byte) error {
	if len(v) == 0 {
		return nil // a node always has its own keys
	}
	st := humancheck.NewState(time.Now().UTC())
	if err := json.Unmarshal(v, st); err != nil {
		return err
	}
	if st.Entries == nil {
		st.Entries = map[string]*humancheck.Entry{}
	}
	if len(st.ChallengeKey) == 0 || len(st.ClearanceKey) == 0 {
		return errors.New("browser check of the group without keys")
	}
	a.humanCheckMu.Lock()
	defer a.humanCheckMu.Unlock()
	if err := a.Store.Swap(ctx, humancheck.StoreKey, old, v); err != nil {
		return err
	}
	a.HumanCheck.Store(st)
	return nil
}

// takeRuleExceptions builds the rules with the grants of the group, then
// stores them. A build that fails leaves the running rules and the stored
// grants.
//
// Nothing is settled here. A grant is one rule of one exception and an
// entry of its own (exceptionCodec), so what two gateways set for one value
// at the same moment are different entries unless they name the same rule,
// and then both say the same: that rule is off for that value. The record
// with the later clock names who took it off and why.
func (a *App) takeRuleExceptions(ctx context.Context, old, v []byte) error {
	next, dropped, err := readExceptionGrants(v)
	if err != nil {
		return err
	}
	if dropped > 0 {
		// exceptionCodec lets none in, so this is a value written past it.
		return fmt.Errorf("%d entries of the group are no grant of a rule exception", dropped)
	}
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	view, nums, err := a.exceptionNums.numbered(next)
	if err != nil {
		return err
	}
	text, err := renderRuleExceptions(view)
	if err != nil {
		return err
	}
	if _, err := a.Composer.SetExceptions(text); err != nil {
		return fmt.Errorf("the rules did not build with the exceptions of the group: %w", err)
	}
	wrote := !nums.same(a.exceptionNums)
	if wrote {
		err = a.putExceptionNumbers(ctx, nums)
	}
	if err == nil {
		err = a.Store.Swap(ctx, ruleExceptionsKey, old, v)
	}
	if err != nil {
		a.keepExceptionNumbers(ctx, wrote)
		if old, rerr := renderRuleExceptions(a.exceptions); rerr == nil {
			_, _ = a.Composer.SetExceptions(old)
		}
		return err
	}
	a.grants, a.exceptions, a.exceptionNums = next, view, nums
	return nil
}

// startSharedState wires the shared things and erasures into the node.
func (a *App) startSharedState(ctx context.Context) {
	a.shared = a.sharedThings()
	a.sharedPending = map[string]map[string]pendingEntry{}
	a.sharedMarks = map[string]map[string]string{}
	a.sharedBase = map[string]map[string]string{}
	for _, class := range []string{contract.ClassSettings, contract.ClassAccess, contract.ClassLogins} {
		a.Cluster.On(class, a.noteShared)
	}
	a.Cluster.On(contract.ClassErasure, func(rec *contract.Record) { a.takeErasure(context.Background(), rec) })
	a.Cluster.On(contract.ClassRoutes, a.takeRoute)
	a.goLoop(ctx, "cluster-routes", tick(routesLookEvery, a.syncRoutes))
	a.Dashboard.Erased = a.erasedInGroup
	// Before the mesh runs: see migrateMarks.
	a.sharedMu.Lock()
	for _, t := range append(append([]sharedThing{}, a.shared...), a.genericThings(ctx, false)...) {
		var local map[string][]byte
		if blob, err := t.read(ctx); err == nil {
			local, _ = t.codec.split(blob)
		}
		a.migrateMarks(t, a.marksOf(t), local)
	}
	a.sharedMu.Unlock()
	a.storeWatch = a.Store.Watch()
	a.goLoop(ctx, "cluster-state", func(ctx context.Context) {
		defer a.storeWatch.Close()
		tick(sharedLookEvery, func() { a.syncShared(ctx) })(ctx)
	})
}

// takeGroupThing makes a thing the group's state on a node that was not in
// step with its group for longer than a removed entry is remembered
// (entryTombstoneKeep): the entries the group holds are taken, the entries
// it does not hold are removed here, and nothing this node held goes to the
// group. Its own record of an entry the group removed may have outlived the
// removal's tombstone, and handed over again it would bring the entry back
// on every node. What it gives up is kept in cluster.db (table replaced).
// Called with sharedMu held, once per thing, at the first round in step.
func (a *App) takeGroupThing(ctx context.Context, t sharedThing, blob []byte, local map[string][]byte) {
	node := a.Cluster
	recs, err := node.State(t.class)
	if err != nil {
		a.sharedCaught[t.key()] = false
		a.sharedDue.Store(true)
		return
	}
	group := groupEntries(t, recs)
	set, del, gone := groupChanges(t, local, group)
	if len(set)+len(del) > 0 {
		next, err := t.codec.join(blob, set, del)
		if err == nil {
			if a.sharedBeforeWrite != nil {
				a.sharedBeforeWrite(t.key())
			}
			err = t.write(ctx, blob, next)
		}
		if errors.Is(err, store.ErrChanged) {
			// The value changed on this node meanwhile: once more with the
			// next round, from what it holds then.
			a.sharedCaught[t.key()] = false
			a.sharedDue.Store(true)
			return
		}
		if err != nil {
			ratelog.Error(a.log, "cluster: this node was away too long and the group's value was not applied; it keeps its own and hands none of it over", "thing", t.key(), "err", err)
		} else {
			// Kept after the write, as syncThing does: only what was given up.
			for k, cur := range gone {
				_ = node.Keep(t.key()+" "+k, cur)
			}
			a.log.Warn("cluster: this node was away too long and took the group's value; what it held is kept in cluster.db (table replaced)", "thing", t.key(), "taken", len(set), "dropped", len(del))
		}
		if blob, err = t.read(ctx); err == nil {
			if l, err := t.codec.split(blob); err == nil {
				local = l
			}
		}
	}
	a.sharedMarks[t.key()], a.sharedBase[t.key()] = make(map[string]string, len(local)), make(map[string]string, len(local))
	for k, v := range local {
		a.setMark(t, k, v)
	}
	a.saveMarks(t)
	a.sharedDue.Store(true)
	a.stateGen.Add(1)
}

// groupEntries collects the entries the group holds of a thing.
func groupEntries(t sharedThing, recs []*contract.Record) map[string][]byte {
	group := map[string][]byte{}
	for _, rec := range recs {
		if thing, ok := contract.ThingOf(rec.Class, rec.ID); !ok || thing != t.id || rec.Deleted {
			continue
		}
		v, err := contract.DecodeValue(rec)
		if err != nil {
			continue
		}
		val, _ := v.Bytes()
		if val == nil {
			val = []byte{}
		}
		group[v.K] = val
	}
	return group
}

// groupChanges compares the group's entries with this node's local entries:
// set and del bring this node to the group's state, gone is what this node
// gives up.
func groupChanges(t sharedThing, local, group map[string][]byte) (set map[string][]byte, del []string, gone map[string][]byte) {
	set = map[string][]byte{}
	del = []string{}
	gone = map[string][]byte{}
	for k, v := range group {
		if cur, here := local[k]; !here || !t.same(k, cur, v) {
			set[k] = v
			if here {
				gone[k] = cur
			}
		}
	}
	for k, cur := range local {
		if _, ok := group[k]; !ok {
			del = append(del, k)
			gone[k] = cur
		}
	}
	return set, del, gone
}

// publishErasure tells the group that an address was erased here (Art. 17
// GDPR), after this node erased it. The record stays 31 days, so a node
// that was away erases too, and is gone with the address after that.
// It returns the sequence number of the record; 0: not handed over.
func (a *App) publishErasure(ip netip.Addr, keepIncidents bool) uint64 {
	node := a.Cluster
	if node == nil {
		return 0
	}
	e := contract.Erasure{IP: ip.String(), KeepIncidents: keepIncidents, Node: node.Name()}
	a.erased.note(ip, time.Now())
	rec, err := node.Publish(contract.ClassErasure, e.IP, &e, false, time.Now().Add(contract.ErasureKeepS*time.Second))
	if err != nil {
		a.log.Error("cluster: erasure not handed to the group: erase the address on every other node by hand", "err", err)
		return 0
	}
	// The block records of the client leave the store of this node. The
	// dashboard noted their lifts and forgot the client in the engine.
	a.eraseGroupBlocks(ip, rec)
	return rec.Seq
}

// takeErasure erases an address another node erased: events, incidents,
// sessions, allowlist entries, exceptions, the running block and the
// requests of the address, as the dashboard does on its own node.
func (a *App) takeErasure(ctx context.Context, rec *contract.Record) {
	e, err := contract.DecodeErasure(rec)
	if err != nil {
		return
	}
	ip, err := netip.ParseAddr(e.IP)
	if err != nil {
		return
	}
	// Noted first: a request of the address that a member hands over from
	// now on is not stored (cluster_data.go).
	a.erased.note(ip, contract.HLCTime(rec.HLC))
	// The blocks from before the erasure end with it, on this node and in
	// its records; no lift is written for that, the node that erased wrote
	// them. Before the store is touched: they end also when that fails.
	a.eraseGroupBlocks(ip, rec)
	if _, err := a.Store.DeleteIP(ctx, e.IP, e.KeepIncidents, dashboard.TruncateBody); err != nil {
		a.log.Error("cluster: an address erased on another node was not erased here", "from", e.Node, "err", err)
		return
	}
	if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		a.Gate.Exceptions.Load(xs)
	}
	_ = a.ReloadAllow(ctx)
	if a.Requests != nil {
		if _, err := a.Requests.ForgetIP(ctx, ip); err != nil {
			a.log.Error("cluster: requests of an address erased on another node were not erased here", "from", e.Node, "err", err)
		}
	}
	a.log.Debug("cluster: erased an address that was erased on a node of the group", "from", e.Node)
}
