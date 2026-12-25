package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// The group of ADR-0010: what the dashboard and the agent API set, who
// passes and who may sign in hold on every node.
//
// Each of these things is a value in schild.db (a row of kv, or a small
// table) made of entries: the rows of a list, the single settings of the
// overlay, the policy of one website. Nothing that writes them knows the
// group. A loop cuts every value into its entries (shared_entries.go),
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

// firstSync is the order a node takes the shared things in at its first sync:
// settings before what rests on them. Between the two parts come the values of
// the modules that are not named here, by the id of their module.
//
// It names what others own, because the order is one of the group and none of them
// knows the others. TestOrderOfTheFirstSync sees a name that nothing has any more.
var firstSync = struct{ first, last []string }{
	first: []string{
		contract.ClassSettings + "/behaviour_rate_limits_v1",
		contract.ClassSettings + "/behaviour_runtime_config_v1",
		contract.ClassSettings + "/waf_runtime_config_v1",
		contract.ClassSettings + "/rules_state_by_v1",
		contract.ClassSettings + "/retention_runtime_config_v1",
	},
	last: []string{
		contract.ClassSettings + "/rule_exceptions_v3",
		contract.ClassSettings + "/" + acceptedID,
		contract.ClassSettings + "/agent_pseudonym_key_v1",
		contract.ClassAccess + "/allowlist",
		contract.ClassAccess + "/ip_exceptions",
		contract.ClassAccess + "/rule_decisions",
		contract.ClassLogins + "/users",
		contract.ClassLogins + "/sessions",
		contract.ClassLogins + "/agent_tokens",
	},
}

// retiredSettings are keys of schild.db an earlier build shared. This one neither hands them
// over nor takes them: their owners read them once, to take over what an older version stored.
var retiredSettings = map[string]bool{"rule_exceptions_v2": true, "settings_overlay_v1": true}

// acceptedID is the thing of the accepted findings of the server check
// (servercheck.Service.SharedValues). It lies in a table of its module, never in
// the kv table.
const acceptedID = "host_accepted"

// sharedThings lists what the group shares and names, in the order of firstSync.
func (s *ClusterState) sharedThings() []sharedThing {
	var things []sharedThing
	for _, v := range s.sharedValues() {
		things = append(things, s.valueThing(v))
	}
	for _, t := range s.sharedTables() {
		things = append(things, s.tableThing(t))
	}
	place := func(t sharedThing) int {
		if i := slices.Index(firstSync.first, t.key()); i >= 0 {
			return i - len(firstSync.first)
		}
		return 1 + slices.Index(firstSync.last, t.key()) // 0: in neither
	}
	slices.SortStableFunc(things, func(x, y sharedThing) int { return place(x) - place(y) })
	return things
}

// sharedValues are what the modules that run now share, by the id of the module, and then
// what those would share that this build lacks.
func (s *ClusterState) sharedValues() []group.SharedValue {
	var out []group.SharedValue
	connected := s.connected.Load()
	for _, m := range connected.sharedValues {
		out = append(out, m.SharedValues()...)
	}
	for _, m := range connected.absent {
		for _, v := range m.ValuesOfAbsentModules() {
			if !slices.ContainsFunc(out, func(of group.SharedValue) bool { return of.Key == v.Key }) {
				out = append(out, v)
			}
		}
	}
	return out
}

// sharedTables are as sharedValues.
func (s *ClusterState) sharedTables() []group.SharedTable {
	var out []group.SharedTable
	connected := s.connected.Load()
	for _, m := range connected.sharedTables {
		out = append(out, m.SharedTables()...)
	}
	for _, m := range connected.absent {
		for _, t := range m.TablesOfAbsentModules() {
			if !slices.ContainsFunc(out, func(of group.SharedTable) bool { return of.Name == t.Name }) {
				out = append(out, t)
			}
		}
	}
	return out
}

func (s *ClusterState) sharedValue(key string) (v group.SharedValue, ok bool) {
	for _, v := range s.sharedValues() {
		if v.Key == key {
			return v, true
		}
	}
	return v, false
}

// valueThing is a shared value. A reload makes the modules anew, so each call
// asks for the value of the one that runs.
func (s *ClusterState) valueThing(v group.SharedValue) sharedThing {
	var codec entryCodec = objectCodec{depth: v.Depth}
	switch {
	case v.ListID != "":
		codec = listCodec{id: v.ListID}
	case v.NameItem != nil:
		codec = namedCodec{name: v.NameItem}
	case v.Whole:
		codec = wholeCodec{}
	}
	t := s.kvThing(v.Key, codec, nil)
	if v.Read != nil {
		t.read = func(ctx context.Context) ([]byte, error) {
			if now, ok := s.sharedValue(v.Key); ok {
				return now.Read(ctx)
			}
			return nil, nil
		}
	}
	if v.Take != nil {
		t.write = func(ctx context.Context, old, value []byte) error {
			return s.takeSharedValue(ctx, v.Key, old, value)
		}
	}
	if v.OnceForGroup {
		t = s.firstOnce(t)
	}
	return t
}

func (s *ClusterState) takeSharedValue(ctx context.Context, key string, old, value []byte) error {
	v, ok := s.sharedValue(key)
	if !ok {
		return fmt.Errorf("no module takes %s", key)
	}
	return v.Take(ctx, old, value)
}

// kvThing is a value of the kv table. write is nil when storing it is all there
// is to do.
func (s *ClusterState) kvThing(id string, codec entryCodec, write func(ctx context.Context, old, v []byte) error) sharedThing {
	if write == nil {
		write = func(ctx context.Context, old, v []byte) error { return s.store.Swap(ctx, id, old, v) }
	}
	return sharedThing{class: contract.ClassSettings, id: id, codec: codec, write: write,
		read: func(ctx context.Context) ([]byte, error) {
			v, err := s.store.Get(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil
			}
			return v, err
		}}
}

// tableThing is a shared table. The module that runs is asked as for a value.
func (s *ClusterState) tableThing(t group.SharedTable) sharedThing {
	return sharedThing{class: t.Class, id: t.Name, codec: tableCodec{pk: store.SharedKeyColumns(t.Name)},
		read: func(ctx context.Context) ([]byte, error) { return s.store.DumpShared(ctx, t.Name) },
		write: func(ctx context.Context, old, v []byte) error {
			if err := s.store.SwapShared(ctx, t.Name, old, v); err != nil {
				return err
			}
			for _, now := range s.sharedTables() {
				if now.Name == t.Name && now.Taken != nil {
					now.Taken(ctx)
				}
			}
			return nil
		}}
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
func (s *ClusterState) firstOnce(t sharedThing) sharedThing {
	t.hold = s.holdFirstKeys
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
func (s *ClusterState) holdFirstKeys() bool {
	node := s.node
	now := time.Now()
	if s.firstKeysSince.IsZero() {
		s.firstKeysSince = now
	}
	_, lead := node.Jobs()
	if !lead.Leads() {
		s.firstKeysLead = time.Time{}
		return now.Sub(s.firstKeysSince) < firstKeysWait
	}
	if s.firstKeysLead.IsZero() {
		s.firstKeysLead = now
	}
	return now.Sub(s.firstKeysLead) < firstKeysSettle
}

// startSharedState wires the shared things and erasures into the node.
func (s *ClusterState) startSharedState(ctx context.Context) {
	s.shared = s.sharedThings()
	s.sharedPending = map[string]map[string]pendingEntry{}
	s.sharedMarks = map[string]map[string]string{}
	s.sharedBase = map[string]map[string]string{}
	for _, class := range []string{contract.ClassSettings, contract.ClassAccess, contract.ClassLogins} {
		s.node.On(class, s.noteShared)
	}
	s.node.On(contract.ClassErasure, func(rec *contract.Record) { s.takeErasure(context.Background(), rec) })
	s.node.On(contract.ClassRoutes, s.takeGroupRoute)
	// Before the mesh runs: see migrateMarks.
	s.sharedMu.Lock()
	for _, t := range append(append([]sharedThing{}, s.shared...), s.genericThings(ctx, false)...) {
		var local map[string][]byte
		if blob, err := t.read(ctx); err == nil {
			local, _ = t.codec.split(blob)
		}
		s.migrateMarks(t, s.marksOf(t), local)
	}
	s.sharedMu.Unlock()
	s.storeWatch = s.store.Watch()
	s.loop("cluster-state", func(ctx context.Context) {
		defer s.storeWatch.Close()
		tick(sharedLookEvery, func() { s.syncShared(ctx) })(ctx)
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
func (s *ClusterState) takeGroupThing(ctx context.Context, t sharedThing, blob []byte, local map[string][]byte) {
	node := s.node
	recs, err := node.State(t.class)
	if err != nil {
		s.sharedCaught[t.key()] = false
		s.sharedDue.Store(true)
		return
	}
	group := t.groupEntries(recs)
	set, del, gone := t.groupChanges(local, group)
	if len(set)+len(del) > 0 {
		next, err := t.codec.join(blob, set, del)
		if err == nil {
			if s.sharedBeforeWrite != nil {
				s.sharedBeforeWrite(t.key())
			}
			err = t.write(ctx, blob, next)
		}
		if errors.Is(err, store.ErrChanged) {
			// The value changed on this node meanwhile: once more with the
			// next round, from what it holds then.
			s.sharedCaught[t.key()] = false
			s.sharedDue.Store(true)
			return
		}
		if err != nil {
			ratelog.Error(s.core.Log, "cluster: this node was away too long and the group's value was not applied; it keeps its own and hands none of it over", "thing", t.key(), "err", err)
		} else {
			// Kept after the write, as syncThing does: only what was given up.
			for k, cur := range gone {
				_ = node.Keep(t.key()+" "+k, cur)
			}
			s.core.Log.Warn("cluster: this node was away too long and took the group's value; what it held is kept in cluster.db (table replaced)", "thing", t.key(), "taken", len(set), "dropped", len(del))
		}
		if blob, err = t.read(ctx); err == nil {
			if l, err := t.codec.split(blob); err == nil {
				local = l
			}
		}
	}
	s.sharedMarks[t.key()], s.sharedBase[t.key()] = make(map[string]string, len(local)), make(map[string]string, len(local))
	for k, v := range local {
		s.setMark(t, k, v)
	}
	s.saveMarks(t)
	s.sharedDue.Store(true)
	s.stateGen.Add(1)
}

// groupEntries collects the entries the group holds of a thing.
func (t sharedThing) groupEntries(recs []*contract.Record) map[string][]byte {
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
func (t sharedThing) groupChanges(local, group map[string][]byte) (set map[string][]byte, del []string, gone map[string][]byte) {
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
func (s *ClusterState) publishErasure(ip netip.Addr, keepIncidents bool) uint64 {
	node := s.node
	e := contract.Erasure{IP: ip.String(), KeepIncidents: keepIncidents, Node: node.Name()}
	s.erased.note(ip, time.Now())
	rec, err := node.Publish(contract.ClassErasure, e.IP, &e, false, time.Now().Add(contract.ErasureKeepS*time.Second))
	if err != nil {
		s.core.Log.Error("cluster: erasure not handed to the group: erase the address on every other node by hand", "err", err)
		return 0
	}
	// The block records of the client leave the store of this node. The
	// dashboard noted their lifts and forgot the client in the engine.
	s.connected.Load().blocks.TakeErasure(ip, rec)
	return rec.Seq
}

// takeErasure erases an address another node erased: events, incidents,
// sessions, allowlist entries, exceptions, the running block and the
// requests of the address, as the dashboard does on its own node.
func (s *ClusterState) takeErasure(ctx context.Context, rec *contract.Record) {
	e, err := contract.DecodeErasure(rec)
	if err != nil {
		return
	}
	ip, err := netip.ParseAddr(e.IP)
	if err != nil {
		return
	}
	// Noted first: a request of the address that a member hands over from
	// now on is not stored (data.go).
	s.erased.note(ip, contract.HLCTime(rec.HLC))
	// The blocks from before the erasure end with it, on this node and in
	// its records; no lift is written for that, the node that erased wrote
	// them. Before the store is touched: they end also when that fails.
	s.connected.Load().blocks.TakeErasure(ip, rec)
	if _, err := stored_events.DeleteIP(ctx, s.store, e.IP, e.KeepIncidents, store.TruncateBody); err != nil {
		s.core.Log.Error("cluster: an address erased on another node was not erased here", "from", e.Node, "err", err)
		return
	}
	for _, m := range s.connected.Load().forgets {
		if err := m.ForgetErasedClient(ctx, ip); err != nil {
			s.core.Log.Error("cluster: a module still holds something of an address erased on another node", "module", fmt.Sprintf("%T", m), "from", e.Node, "err", err)
		}
	}
	s.core.Log.Debug("cluster: erased an address that was erased on a node of the group", "from", e.Node)
}

// tick runs f every d.
func tick(d time.Duration, f func()) func(context.Context) {
	return func(ctx context.Context) {
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				f()
			}
		}
	}
}
