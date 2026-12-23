package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// Everything set at runtime is shared (initiator, 2026-11-22). The things
// of shared.go are registered by hand, each with the codec and the
// reload it needs. Every other key of the key-value store in schild.db
// travels all the same, without a line here: a feature that stores a new
// setting is shared in a group the day it is written. Only the keys of
// contract.PerNodeSettings stay on their node, each with its reason.
//
// A key nobody registered is cut by the shape of its value (autoCodec). Its
// owner sees a change of another node in the store at once; an owner that
// keeps the value in memory registers a reload next to where it reads the
// key (ClusterState.onSharedKey).

// maxGenericThings bounds the keys shared without registration.
const maxGenericThings = 256

// markGenericThings is the note of the keys this node has shared so far, so
// a key removed here is still known, and removed for the group.
const markGenericThings = "generic_things"

// autoCodec cuts a value nobody registered by its shape, so two nodes that
// change different parts of it both keep their change:
//
//   - a JSON object with fields: one entry per top-level field, key
//     `o["field"]`;
//   - a JSON list of objects that each carry a string "id", none twice: one
//     entry per object, key `l["id"]`;
//   - anything else, the empty object and the empty list included: one
//     entry, key "", and the later change wins.
//
// What an owner can rely on: a value in one piece arrives with the bytes it
// was stored with, and every change of its bytes is shared. An object with
// fields and a list of objects with ids are read as JSON. Their fields may
// come back in another order and without blanks, a name that comes twice in
// one object keeps its last value, and a change of order or blanks alone is
// no change. The order of a list of another shape counts, and so does every
// digit of a number.
//
// The first letter of a key names the shape, so a node that holds nothing
// of the value yet knows how to put the entries together.
type autoCodec struct{}

const (
	autoObject = 'o'
	autoList   = 'l'
)

func autoShape(blob []byte) byte {
	t := bytes.TrimSpace(blob)
	if len(t) == 0 || !json.Valid(t) {
		return 0
	}
	switch t[0] {
	case '{':
		var obj map[string]json.RawMessage
		if json.Unmarshal(t, &obj) == nil && len(obj) > 0 {
			return autoObject
		}
	case '[':
		if _, items, err := (listCodec{id: "id"}).items(t); err == nil && len(items) > 0 && autoListIDs(t, len(items)) {
			return autoList
		}
	}
	return 0
}

// autoListIDs reports whether every item of the list has a string id and
// no id comes twice (n is the number of distinct ids).
func autoListIDs(blob []byte, n int) bool {
	var list []struct {
		ID *string `json:"id"`
	}
	if json.Unmarshal(blob, &list) != nil || len(list) != n {
		return false
	}
	for _, it := range list {
		if it.ID == nil || *it.ID == "" {
			return false
		}
	}
	return true
}

func (autoCodec) split(blob []byte) (map[string][]byte, error) {
	if len(blob) == 0 {
		return map[string][]byte{}, nil
	}
	switch autoShape(blob) {
	case autoObject:
		in, err := (objectCodec{depth: 1}).split(blob)
		if err != nil {
			return nil, err
		}
		out := make(map[string][]byte, len(in))
		for k, v := range in {
			out[string(rune(autoObject))+k] = v
		}
		return out, nil
	case autoList:
		in, err := (listCodec{id: "id"}).split(blob)
		if err != nil {
			return nil, err
		}
		out := make(map[string][]byte, len(in))
		for k, v := range in {
			out[string(rune(autoList))+k] = v
		}
		return out, nil
	}
	return map[string][]byte{"": blob}, nil
}

// opaque: a value in one piece (key "") belongs to an owner the gateway does
// not know, and the sync never rewrites it. It is the same value only by its
// bytes. A field of an object and an item of a list are JSON the sync reads
// and writes again, with the fields in the order of the alphabet, so they
// are the same when they say the same (sharedThing.sum).
func (autoCodec) opaque(key string) bool { return key == "" }

// part returns the entries of one shape, without the letter.
func autoPart(shape byte, set map[string][]byte, del []string) (map[string][]byte, []string) {
	s := map[string][]byte{}
	for k, v := range set {
		if len(k) > 0 && k[0] == shape {
			s[k[1:]] = v
		}
	}
	var d []string
	for _, k := range del {
		if len(k) > 0 && k[0] == shape {
			d = append(d, k[1:])
		}
	}
	return s, d
}

func (autoCodec) join(blob []byte, set map[string][]byte, del []string) ([]byte, error) {
	if v, ok := set[""]; ok {
		return v, nil
	}
	have := autoShape(blob)
	want := have
	for k := range set {
		if len(k) > 0 && k[0] == autoObject {
			want = autoObject
			break
		}
		if len(k) > 0 && k[0] == autoList {
			want = autoList
		}
	}
	switch want {
	case autoObject:
		s, d := autoPart(autoObject, set, del)
		base := blob
		if have != autoObject {
			base = nil
		}
		return (objectCodec{depth: 1}).join(base, s, d)
	case autoList:
		s, d := autoPart(autoList, set, del)
		base := blob
		if have != autoList {
			base = nil
		}
		return (listCodec{id: "id"}).join(base, s, d)
	}
	// One piece: only its own removal says anything.
	for _, k := range del {
		if k == "" {
			return nil, nil
		}
	}
	return blob, nil
}

// onSharedKey registers what brings a key of the store into force after
// another node of the group changed it: called with the new value (empty:
// removed) after it was stored. A feature that keeps a value of the store
// in memory calls this once, next to where it reads the key. Without a
// reload the value is in the store all the same.
func (s *ClusterState) onSharedKey(key string, reload func(ctx context.Context, v []byte)) {
	s.sharedHooksMu.Lock()
	defer s.sharedHooksMu.Unlock()
	if s.sharedHooks == nil {
		s.sharedHooks = map[string]func(context.Context, []byte){}
	}
	s.sharedHooks[key] = reload
}

func (s *ClusterState) genericThing(id string) sharedThing {
	return s.kvThing(id, autoCodec{}, func(ctx context.Context, old, v []byte) error {
		if err := s.core.Store.Swap(ctx, id, old, v); err != nil {
			return err
		}
		s.sharedHooksMu.Lock()
		reload := s.sharedHooks[id]
		s.sharedHooksMu.Unlock()
		if reload != nil {
			reload(ctx, v)
		}
		for _, f := range modules.All[group.FollowsSharedKey](s.core.Services()) {
			if f.SharedKey() == id {
				f.FollowShared(ctx, v)
			}
		}
		return nil
	})
}

// genericSeed sets up the two notes of the keys shared without registration
// on their first call: the things this build names, and the keys this node
// shared before, as far as the mark says.
func (s *ClusterState) genericSeed() {
	// Named in a build without the server check too: it is no key of the store
	// there, and taken for one it would be removed for the whole group.
	s.sharedNamed = map[string]bool{contract.ClassSettings + "/" + acceptedID: true}
	for _, t := range s.shared {
		s.sharedNamed[t.key()] = true
	}
	s.sharedGeneric = map[string]bool{}
	raw := s.node.Mark(markGenericThings)
	if raw == "" {
		return
	}
	var ids []string
	if json.Unmarshal([]byte(raw), &ids) != nil {
		return
	}
	for _, id := range ids {
		// Not a thing this build names or has retired. A gateway
		// that ran an earlier build noted a thing it did not know
		// (rule_exceptions_v3, while other gateways already ran
		// this build) as a key of the store. Kept, the thing
		// would be shared twice, once without its codec.
		if !s.gateway.Retired[id] && !s.sharedNamed[contract.ClassSettings+"/"+id] {
			s.sharedGeneric[id] = true
		}
	}
}

// addGenericKey notes one key of the store as shared without registration,
// unless it is named, retired or per node. A key that cannot be shared is
// named with its reason, at most once per round.
func (s *ClusterState) addGenericKey(id string) {
	if s.sharedGeneric[id] || s.sharedNamed[contract.ClassSettings+"/"+id] || s.gateway.Retired[id] {
		return
	}
	if !contract.SettingKey(id) {
		if _, perNode := contract.PerNodeSettings[id]; !perNode {
			ratelog.Warn(s.core.Log, "cluster: a key of the store has a name that cannot be shared (lower-case letters, digits and _, at most 64); it holds on this node only", "key", id)
		}
		return
	}
	if len(s.sharedGeneric) >= maxGenericThings {
		ratelog.Warn(s.core.Log, "cluster: too many keys of the store to share; a key holds on this node only", "key", id, "max", maxGenericThings)
		return
	}
	s.sharedGeneric[id] = true
}

// addGenericKeys notes every key of this node's store that is shared without
// registration, and every key another node sent for one.
func (s *ClusterState) addGenericKeys(ctx context.Context) {
	if keys, err := s.core.Store.Keys(ctx); err == nil {
		for _, k := range keys {
			s.addGenericKey(k)
		}
	}
	prefix := contract.ClassSettings + "/"
	for k := range s.sharedPending {
		if strings.HasPrefix(k, prefix) {
			s.addGenericKey(k[len(prefix):])
		}
	}
}

// addGenericFromGroup notes the keys the group holds and this node never
// heard of. It reads the group's records once, at the first round in step.
func (s *ClusterState) addGenericFromGroup(synced bool) {
	// Once in step: what the group holds and this node never heard of.
	if !synced || s.sharedGenericCaught {
		return
	}
	s.sharedGenericCaught = true
	recs, err := s.node.State(contract.ClassSettings)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if thing, ok := contract.ThingOf(rec.Class, rec.ID); ok {
			s.addGenericKey(thing)
		}
	}
}

// genericIDs returns the keys shared without registration in a fixed order,
// and notes the keys this node has shared so far when one was added.
func (s *ClusterState) genericIDs(before int) []string {
	ids := make([]string, 0, len(s.sharedGeneric))
	for id := range s.sharedGeneric {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) != before {
		if raw, err := json.Marshal(ids); err == nil {
			_ = s.node.SetMark(markGenericThings, string(raw))
		}
	}
	return ids
}

// genericThings returns the keys of the store that are shared without
// registration: what the store holds, what another node sent, and what this
// node shared before (a key removed here is removed for the group). Called
// with sharedMu held.
func (s *ClusterState) genericThings(ctx context.Context, synced bool) []sharedThing {
	if s.sharedNamed == nil {
		s.genericSeed()
	}
	before := len(s.sharedGeneric)
	s.addGenericKeys(ctx)
	s.addGenericFromGroup(synced)
	ids := s.genericIDs(before)
	out := make([]sharedThing, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.genericThing(id))
	}
	return out
}
