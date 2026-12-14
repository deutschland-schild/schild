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
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// The group of MVP-27 (D105): what the dashboard and the agent API set, who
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
		a.kvThing(ruleExceptionsKey, listCodec{id: "id"}, a.takeRuleExceptions),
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

// takeRuleExceptions builds the rules with the exceptions of the group,
// then stores them. A build that fails leaves the running rules and the
// stored exceptions.
func (a *App) takeRuleExceptions(ctx context.Context, old, v []byte) error {
	var next []contractapi.RuleException
	if len(v) > 0 {
		if err := json.Unmarshal(v, &next); err != nil {
			return err
		}
	}
	for i := range next {
		if next[i].SetBy == "" {
			next[i].SetBy = contractapi.SetByAgent
		}
	}
	text, err := renderRuleExceptions(next)
	if err != nil {
		return err
	}
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	if _, err := a.Composer.SetExceptions(text); err != nil {
		return fmt.Errorf("the rules did not build with the exceptions of the group: %w", err)
	}
	if err := a.Store.Swap(ctx, ruleExceptionsKey, old, v); err != nil {
		if old, rerr := renderRuleExceptions(a.exceptions); rerr == nil {
			_, _ = a.Composer.SetExceptions(old)
		}
		return err
	}
	a.noteReplacedExceptions(next)
	a.exceptions = next
	return nil
}

// noteReplacedExceptions logs and keeps every exception this gateway held
// that the group replaces with another exception of the same id. Two
// gateways drew the same id for two exceptions at the same moment
// (freeExceptionID): the later one stands in the group, and the other is
// gone on every gateway. It is kept in cluster.db (table replaced), and the
// log line names it, so the operator can set it again. A change of an
// exception never touches website, path, target or repository, so a
// difference there is another exception. It runs under exceptionsMu.
func (a *App) noteReplacedExceptions(next []contractapi.RuleException) {
	for _, x := range a.exceptions {
		i := slices.IndexFunc(next, func(n contractapi.RuleException) bool { return n.ID == x.ID })
		if i < 0 {
			continue
		}
		if n := next[i]; n.Website == x.Website && n.Path == x.Path && n.Target == x.Target && n.Repository == x.Repository {
			continue
		}
		var kerr error = errors.New("no cluster node")
		if raw, err := json.Marshal(x); err != nil {
			kerr = err
		} else if a.Cluster != nil {
			kerr = a.Cluster.Keep(contract.ClassSettings+"/"+ruleExceptionsKey+" ["+strconv.Itoa(x.ID)+"]", raw)
		}
		args := []any{"id", x.ID, "website", x.Website, "path", x.Path, "target", x.Target, "repository", x.Repository, "rules", strings.Join(x.Rules, ","), "set_by", x.SetBy}
		if kerr == nil {
			a.log.Warn("cluster: another gateway set a different rule exception with the same id at the same moment; this one is gone from the group and kept in cluster.db (table replaced), set it again", args...)
		} else {
			a.log.Error("cluster: another gateway set a different rule exception with the same id at the same moment; this one is gone from the group and could not be kept in cluster.db (table replaced), set it again", append(args, "err", kerr)...)
		}
	}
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

// The loop of the shared things looks four times a second and works only
// when there is something to do: the store of this node changed (a setting
// made here, or by a command on the host that writes into the same file), a
// record of another node arrived, a repair was asked for, the node came in
// step, or a round left work over. Otherwise it reads nothing; an idle node
// used to read every shared value four times a second. After sharedSafety
// it works once all the same, so a signal that was missed cannot stall it.
const sharedLookEvery = 250 * time.Millisecond

var sharedSafety = 15 * time.Second

// pendingEntry is an entry another node changed, waiting to be put into
// its value: v nil means it is gone.
type pendingEntry struct {
	v    []byte
	node string
}

// entryTombstoneKeep is how long the record of a removed entry stays. A
// node that was not in step for longer takes the group's state anew
// (cluster.Node.TakesGroupState, takeGroupThing).
const entryTombstoneKeep = cluster.EntryTombstoneKeep

// removedSuffix ends the name of a row of the table replaced that stands for
// a removal this node made and gave up for the group's value. The row holds
// no value.
const removedSuffix = " (removed)"

// maxEntryPublishes bounds the entries of one thing a node hands over per
// round; the rest follows with the next.
const maxEntryPublishes = 500

// noteShared notes an entry another node published. It runs in the
// goroutine of the sync and only notes: the loop puts the entries of a
// thing into its value together, so ten changed rows are one write.
func (a *App) noteShared(rec *contract.Record) {
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return
	}
	thing, ok := contract.ThingOf(rec.Class, rec.ID)
	if !ok {
		return
	}
	p := pendingEntry{node: v.Node}
	if !rec.Deleted {
		val, _ := v.Bytes()
		if val == nil {
			val = []byte{}
		}
		p.v = val
	}
	a.sharedMu.Lock()
	if a.sharedPending[rec.Class+"/"+thing] == nil {
		a.sharedPending[rec.Class+"/"+thing] = map[string]pendingEntry{}
	}
	a.sharedPending[rec.Class+"/"+thing][v.K] = p
	a.sharedMu.Unlock()
}

// marks returns what this node last brought in step with the group of a
// thing: entry key -> hash of its value. Called with sharedMu held.
//
// The hash is the one of the value in one JSON form (canonSum), not of its
// bytes, for every entry the gateway cuts out of JSON it owns
// (sharedThing.sum). A value is written in two forms: by the code that owns it, with
// the fields of an entry in the order of its Go type, and by the sync, which
// puts entries of other nodes in and writes the fields in the order of the
// alphabet. Compared by its bytes, every entry of a value read as changed
// after each such write, and the node published entries nobody had changed
// as its own, with a new clock. Such a record stood against what another
// node did with the entry at the same moment: a policy removed on one
// gateway came back when another gateway changed the policy of another
// website in the same second.
//
// A mark of this form starts with markForm. A mark without it is one of
// 0.1.0-alpha.15, which hashed the bytes of the entry (legacyMark), and
// migrateMarks rewrites it.
//
// The marks are stored in two places, so that a gateway set back to
// 0.1.0-alpha.15 finds marks it can read. That version reads the mark
// "entries:<thing>" and compares each mark with the hash of the bytes of the
// entry. Marks of the new form in that place read as "changed" on it for
// every entry: it took a record that repeated the last shared value as news,
// over a change made on the node that had not left yet. So that place keeps
// what 0.1.0-alpha.15 wrote there: per entry the hash of the bytes this node
// held when it brought the entry in step (sharedBase). The marks of the new
// form are stored next to it, under marksV2, each with the hash of the old
// place it was made with. A mark of the new form counts only while the old
// place still holds that hash. When the old place says something else, a
// gateway of the earlier version ran on this directory meanwhile and brought
// the entry in step anew: its mark is the later one, and it is read as a
// legacy mark, as after an upgrade.
func (a *App) marksOf(t sharedThing) map[string]string {
	if m, ok := a.sharedMarks[t.key()]; ok {
		return m
	}
	base := map[string]string{}
	if raw := a.Cluster.Mark(marksV1 + t.key()); raw != "" {
		_ = json.Unmarshal([]byte(raw), &base)
	}
	v2 := map[string]markV2{}
	if raw := a.Cluster.Mark(marksV2 + t.key()); raw != "" {
		_ = json.Unmarshal([]byte(raw), &v2)
	}
	m := make(map[string]string, len(base))
	for k, b := range base {
		if !legacyMark(b) {
			// Written by a build between the two releases, which put marks
			// of the new form into the old place. The hash of the bytes is
			// not known: the next round in step notes it.
			m[k] = b
			delete(base, k)
		} else if e, ok := v2[k]; ok && e.B == b && !legacyMark(e.M) {
			m[k] = e.M
		} else {
			m[k] = b
		}
	}
	a.sharedMarks[t.key()], a.sharedBase[t.key()] = m, base
	return m
}

// marksV1 is the place of the marks 0.1.0-alpha.15 reads and writes, marksV2
// the place of the marks of the new form. Both start with "entries:": a node
// that was away too long drops every mark that starts so (cluster.Node,
// forgetShared), in 0.1.0-alpha.15 too.
const (
	marksV1 = "entries:"
	marksV2 = "entries:v2:"
)

// markV2 is a mark of the new form as it is stored: the mark, and the hash
// of the bytes in the old place it belongs to.
type markV2 struct {
	M string `json:"m"`
	B string `json:"b"`
}

// setMark notes that this node brought entry k of t in step while it held v.
// Called with sharedMu held, after marksOf.
func (a *App) setMark(t sharedThing, k string, v []byte) {
	a.sharedMarks[t.key()][k] = t.mark(k, v)
	a.sharedBase[t.key()][k] = sum(v)
}

// dropMark forgets the mark of an entry that is gone.
func (a *App) dropMark(t sharedThing, k string) {
	delete(a.sharedMarks[t.key()], k)
	delete(a.sharedBase[t.key()], k)
}

// markForm starts a mark that says how it was made: the hash of the entry
// the way its thing compares values (sharedThing.sum).
const markForm = "2:"

// legacyMark reports whether a mark is one of 0.1.0-alpha.15: the hash of
// the bytes the gateway held of the entry then.
func legacyMark(m string) bool { return !strings.HasPrefix(m, markForm) }

// opaque reports whether an entry is a value the gateway does not read: a
// key, or a value of another owner in one piece. Such a value is the same
// only when its bytes are the same.
func (t sharedThing) opaque(k string) bool {
	o, ok := t.codec.(interface{ opaque(key string) bool })
	return ok && o.opaque(k)
}

// sum is the hash two values of an entry share when they are the same value.
// What the gateway cuts out of JSON it owns (a row, an item of a list, a
// field of an object) is the same when it says the same: the code that owns
// a value and the sync write the fields of an entry in different orders. An
// opaque entry is the same by its bytes.
func (t sharedThing) sum(k string, v []byte) string {
	if t.opaque(k) {
		return sum(v)
	}
	return canonSum(v)
}

func (t sharedThing) same(k string, v, w []byte) bool { return t.sum(k, v) == t.sum(k, w) }

// mark is the mark of an entry that holds v.
func (t sharedThing) mark(k string, v []byte) string { return markForm + t.sum(k, v) }

// marked reports whether mark m says v. A legacy mark was made of bytes
// this build cannot see any more, so it says v when it is the hash of the
// bytes of v or of v in one JSON form: a value the sync of the old build
// wrote is in that form already.
func (t sharedThing) marked(k, m string, v []byte) bool {
	if !legacyMark(m) {
		return m == t.mark(k, v)
	}
	return m != "" && (m == sum(v) || (!t.opaque(k) && m == canonSum(v)))
}

// entryRecord returns the record that is the state of an entry of a thing,
// nil when there is none.
func (a *App) entryRecord(t sharedThing, k string) (*contract.Record, error) {
	if a.sharedGet != nil {
		return a.sharedGet(t.key(), k)
	}
	return a.Cluster.Get(t.class, contract.EntryID(t.id, k))
}

// entryValue returns what a record says of its entry: the value, nil for a
// removal. ok is false for a record that is not read.
func entryValue(rec *contract.Record) (p pendingEntry, ok bool) {
	v, err := contract.DecodeValue(rec)
	if err != nil {
		return p, false
	}
	p = pendingEntry{node: v.Node}
	if !rec.Deleted {
		val, _ := v.Bytes()
		if val == nil {
			val = []byte{}
		}
		p.v = val
	}
	return p, true
}

// migrateMarks rewrites the marks 0.1.0-alpha.15 left. A legacy mark is the
// hash of bytes, and a record that says the same in another order of fields
// does not match it: after an upgrade such a record read as news and took
// back a change made on this node that had not left yet. So each legacy
// mark is tied to a value this build can compare, while that value is still
// at hand: the entry as this node holds it, when nothing changed here, or
// else the record that is the state of the entry, which is the value this
// node last shared unless another node changed the entry since. It runs
// before the mesh starts (startSharedState), so no record of this run has
// replaced the last shared one, and again with every round until no legacy
// mark is left. A mark that fits neither stays as it is: the entry changed
// here and in the group, and syncThing keeps what this node held when the
// group's value replaces it. local is nil when the value was not read.
// Called with sharedMu held.
func (a *App) migrateMarks(t sharedThing, marks map[string]string, local map[string][]byte) {
	changed := false
	for k, m := range marks {
		if !legacyMark(m) {
			continue
		}
		if cur, here := local[k]; here && t.marked(k, m, cur) {
			marks[k] = t.mark(k, cur)
			changed = true
			continue
		}
		rec, err := a.entryRecord(t, k)
		if err != nil || rec == nil || rec.Deleted {
			continue
		}
		if p, ok := entryValue(rec); ok && t.marked(k, m, p.v) {
			marks[k] = t.mark(k, p.v)
			changed = true
		}
	}
	if changed {
		a.saveMarks(t)
	}
}

// saveMarks stores the marks of a thing in both places (marksOf). The old
// place first: a stop between the two writes leaves marks of the new form
// that do not fit the old place, and those are read as legacy marks, which
// say what this node holds.
func (a *App) saveMarks(t sharedThing) {
	marks, base := a.sharedMarks[t.key()], a.sharedBase[t.key()]
	v1, v2 := make(map[string]string, len(marks)), make(map[string]markV2, len(marks))
	for k, m := range marks {
		b, ok := base[k]
		switch {
		case legacyMark(m):
			v1[k] = m
		case ok:
			v1[k], v2[k] = b, markV2{M: m, B: b}
		default:
			// A mark of the new form without the hash of its bytes (marksOf)
			// stays where it was found until a round in step notes the hash.
			v1[k] = m
		}
	}
	raw, err := json.Marshal(v1)
	if err == nil {
		err = a.Cluster.SetMark(marksV1+t.key(), string(raw))
	}
	if err == nil {
		if raw, err = json.Marshal(v2); err == nil {
			err = a.Cluster.SetMark(marksV2+t.key(), string(raw))
		}
	}
	if err != nil {
		a.log.Warn("cluster: marks not written", "thing", t.key(), "err", err)
	}
}

// syncShared brings every shared thing in step with the group: it puts the
// entries other nodes changed into the value, and publishes the entries
// that changed on this node.
func (a *App) syncShared(ctx context.Context) {
	node := a.Cluster
	if node == nil || node.Removed() {
		return
	}
	// The look comes before the reading: what is written while this round
	// reads is seen by the next look.
	if a.storeWatch == nil || a.storeWatch.Changed(ctx) {
		a.stateGen.Add(1)
		a.sharedDue.Store(true)
	}
	a.sharedMu.Lock()
	defer a.sharedMu.Unlock()
	synced := node.Synced()
	now := time.Now()
	if !a.sharedRuleRetry.IsZero() && !now.Before(a.sharedRuleRetry) {
		a.reloadSharedRules(ctx)
	}
	if !a.sharedDue.Swap(false) && len(a.sharedPending) == 0 && a.sharedRepair == nil && synced == a.sharedWasSynced && now.Sub(a.sharedRan) < sharedSafety {
		return
	}
	a.sharedRan, a.sharedWasSynced = now, synced
	a.sharedRounds.Add(1)
	repair := a.sharedRepair
	a.sharedRepair = nil
	for _, t := range a.shared {
		if repair[t.class] {
			a.repairThing(ctx, t)
		}
		a.syncThing(ctx, t, synced)
	}
	// Every other key of the store, shared without registration.
	for _, t := range a.genericThings(ctx, synced) {
		if repair[t.class] {
			a.repairThing(ctx, t)
		}
		a.syncThing(ctx, t, synced)
	}
	if synced {
		// Noted in the node's store, not only in memory: after a restart
		// that finds no member it decides whether the node may serve alone.
		if !a.inStepNoted.Swap(true) && node.Mark(markInStep) == "" {
			_ = node.SetMark(markInStep, "1")
		}
		a.sharedApplied.Store(true)
	}
}

// syncThing is syncShared for one thing. Called with sharedMu held.
func (a *App) syncThing(ctx context.Context, t sharedThing, synced bool) {
	node := a.Cluster
	blob, err := t.read(ctx)
	if err != nil {
		a.sharedDue.Store(true) // read again with the next look
		return
	}
	local, err := t.codec.split(blob)
	if err != nil {
		ratelog.Warn(a.log, "cluster: a value of this node is not read as entries, it is not shared", "thing", t.key(), "err", err)
		return
	}
	marks := a.marksOf(t)
	base := a.sharedBase[t.key()]
	a.migrateMarks(t, marks, local)
	// changed: the state of this node changed. savedBase: only a mark for
	// 0.1.0-alpha.15 did, which is stored and nothing more.
	changed, savedBase := false, false

	// What other nodes changed since the last round.
	pending := a.sharedPending[t.key()]
	// The first time this node is in step with the group: take the entries
	// the group holds and this node never saw. An entry both hold is the
	// group's; what this node held of it is kept.
	if synced && !a.sharedCaught[t.key()] {
		if a.sharedCaught == nil {
			a.sharedCaught = map[string]bool{}
		}
		if node.TakesGroupState() {
			a.sharedCaught[t.key()] = true
			delete(a.sharedPending, t.key())
			a.takeGroupThing(ctx, t, blob, local)
			return
		}
		recs, err := a.classState(t)
		if err != nil {
			// Not read. The thing counts as taken only once the records
			// were read: marked as taken here, a record this node received
			// before it stopped and never applied waited for the repair,
			// and the round went on to publish what this node holds over
			// records it had not looked at. Nothing of this round is applied
			// or published, and what was noted stays noted.
			a.sharedDue.Store(true)
			ratelog.Warn(a.log, "cluster: the records of the group were not read at the first round in step, the thing waits", "thing", t.key(), "err", err)
			return
		}
		a.sharedCaught[t.key()] = true
		for _, rec := range recs {
			if thing, ok := contract.ThingOf(rec.Class, rec.ID); !ok || thing != t.id {
				continue
			}
			v, err := contract.DecodeValue(rec)
			if err != nil {
				continue
			}
			p, ok := entryValue(rec)
			if !ok {
				continue
			}
			if _, queued := pending[v.K]; queued {
				continue
			}
			if m, seen := marks[v.K]; seen {
				// An entry this node brought in step before. Its record
				// may have changed without a note: the node took the
				// record into cluster.db and stopped before this loop put
				// it into the value, and the note went with the process.
				// When nothing changed here since, the record is taken
				// now. It used to wait for the repair, and after an
				// upgrade from marks of bytes the node published its old
				// value over it, with a new clock. A legacy mark that fits
				// neither side (migrateMarks) is taken as well: nothing
				// says which change is later, the group's stands on every
				// node already, and what this node held is kept.
				cur, here := local[v.K]
				unchanged := here && t.marked(v.K, m, cur)
				news := p.v == nil || !t.marked(v.K, m, p.v)
				if !news || !(unchanged || (legacyMark(m) && rec.Origin != node.ID())) {
					continue
				}
				if here && p.v != nil && t.same(v.K, cur, p.v) {
					continue
				}
			} else if rec.Deleted {
				continue
			}
			if pending == nil {
				pending = map[string]pendingEntry{}
			}
			pending[v.K] = p
		}
	}
	delete(a.sharedPending, t.key())
	// A record that says what this node already brought in step is no news:
	// the same entry carried into a new group by two nodes, or a value set
	// back to what it was. It must not take back a change made on this node
	// that has not left yet (a node publishes only once it is in step).
	//
	// And what was noted is not taken on trust: between the note and this
	// round the record of the entry may have lost. The handler notes a
	// record when it arrives; a record this node publishes a moment later,
	// or one of a third node, may beat it, and then the note names a value
	// that is not the group's any more. Applied all the same, it left this
	// node with a value no record holds while its marks said "in step"
	// (third lab measurement, S2: two nodes wrote the first keys of the
	// browser check in the same second, and one ran with the loser for half
	// a minute, until the repair). So every noted entry is looked up: the
	// record that is the state of the entry now decides, by the clocks, not
	// by which note came first.
	self := node.ID()
	deferred := map[string]bool{} // entries that wait for the next round
	for k, p := range pending {
		rec, err := a.entryRecord(t, k)
		if err != nil {
			// Not read, so nothing says whether the note still names the
			// state of the entry. Applied on trust, a note of a record that
			// lost meanwhile put an old value over the one the group holds.
			// The entry waits for the next round and its lookup, and nothing
			// of it is published in this one.
			a.deferEntry(t, k, p)
			delete(pending, k)
			deferred[k] = true
			ratelog.Warn(a.log, "cluster: the record of an entry was not read, the entry waits", "thing", t.key(), "err", err)
			continue
		}
		if rec == nil {
			delete(pending, k) // no record holds the entry any more
			continue
		}
		cur, here := local[k]
		mark, marked := marks[k]
		if rec.Origin == self && ((here && (!marked || !t.marked(k, mark, cur))) || (!here && marked)) {
			// This node's own record is the state, and the entry changed
			// here since: that change leaves with this round.
			delete(pending, k)
			continue
		}
		var ok bool
		if p, ok = entryValue(rec); !ok {
			continue
		}
		if (p.v == nil && !here && !marked) || (p.v != nil && here && t.same(k, cur, p.v) && marked && t.marked(k, mark, cur)) {
			delete(pending, k) // this node holds the state of the entry already
			continue
		}
		pending[k] = p
	}
	for k, p := range pending {
		// A removal is always taken: an entry the group removed never
		// comes back through a node that still holds it.
		if m, seen := marks[k]; p.v != nil && seen && t.marked(k, m, p.v) {
			delete(pending, k)
		}
	}
	if len(pending) > 0 {
		// The removal of the last entry of an object leaves the object
		// empty, and the node that removed it may hold the empty object as
		// an entry of its own (the map of the website policies: `["entries"]`
		// with the value {}). That entry said nothing while this node held
		// entries in the object, so it was not put in when it came. Now it
		// says what the object is: the record that is its state is put in
		// with the removal. Without it this node held no object where the
		// group holds an empty one, the two named a difference of their
		// states, and only the repair ended it.
		//
		// The record is put in whatever it says. The codec decides whether
		// it takes effect: an object that still holds entries on this node
		// keeps them, against an empty object and against any other value
		// (objectCodec.join), so the removal of one entry never installs a
		// value over the entries next to it.
		if pc, ok := t.codec.(interface{ parents(key string) []string }); ok {
			for k, p := range pending {
				if p.v != nil {
					continue
				}
				for _, pk := range pc.parents(k) {
					if _, queued := pending[pk]; queued {
						continue
					}
					if _, here := local[pk]; here {
						continue
					}
					rec, err := a.entryRecord(t, pk)
					if err != nil {
						// Not read. Applied now, the removal left this node
						// without the object the group holds, until the
						// repair. It waits for the next round and its lookup.
						a.deferEntry(t, k, p)
						delete(pending, k)
						ratelog.Warn(a.log, "cluster: the record of an object was not read, the removal of its entry waits", "thing", t.key(), "err", err)
						break
					}
					if rec == nil || rec.Deleted {
						continue
					}
					if pe, ok := entryValue(rec); ok {
						pending[pk] = pe
					}
				}
			}
		}
	}
	if len(pending) > 0 {
		set, del := map[string][]byte{}, []string{}
		from := ""
		for k, p := range pending {
			from = p.node
			if p.v == nil {
				del = append(del, k)
			} else {
				set[k] = p.v
			}
		}
		// What the marks say is what this round stored, not what it reads
		// back: a change made on this node between the two is a change of
		// its own and leaves with this round. Marked as in step, it stayed
		// on this node, a value no record holds, until the repair put the
		// value of the group back over it.
		var stored map[string][]byte
		next, err := t.codec.join(blob, set, del)
		if err == nil {
			stored, err = t.codec.split(next)
		}
		if err == nil {
			if a.sharedBeforeWrite != nil {
				a.sharedBeforeWrite(t.key())
			}
			err = t.write(ctx, blob, next)
		}
		if errors.Is(err, store.ErrChanged) {
			// The value changed on this node while this round put it
			// together. Nothing is written and nothing is noted: the entries
			// wait, and the next round reads the value anew.
			if a.sharedPending[t.key()] == nil {
				a.sharedPending[t.key()] = map[string]pendingEntry{}
			}
			for k, p := range pending {
				if _, newer := a.sharedPending[t.key()][k]; !newer {
					a.sharedPending[t.key()][k] = p
				}
			}
			a.sharedDue.Store(true)
			return
		}
		if err != nil {
			// The node keeps its own. It notes the entries as in step all
			// the same: its own value of them must not go to the group as
			// if it were a new change.
			stored = local
			ratelog.Error(a.log, "cluster: a change of another node was not applied, this node keeps its own", "thing", t.key(), "from", from, "err", err)
		} else {
			// Any local entry never brought in step yet that is replaced by
			// the group's value is kept in cluster.db (table replaced).
			// So is an entry under a legacy mark that fits neither side
			// (migrateMarks): it changed here, and nothing says whether the
			// group's value is later.
			for k, p := range pending {
				cur, here := local[k]
				if m, seen := marks[k]; seen && legacyMark(m) && !here && p.v != nil {
					// Removed on this node under a legacy mark that does not
					// fit the group's value: the group changed the entry
					// too, and nothing says which is later. The group's
					// value stands, so the entry is back here. There is no
					// value to keep, so the removal itself is kept: a row
					// without a value, under the name of the entry and
					// removedSuffix.
					if kerr := node.Keep(t.key()+" "+k+removedSuffix, []byte{}); kerr == nil {
						a.log.Warn("cluster: this node had removed an entry and takes the group's value of it; the removal is noted in cluster.db (table replaced), remove the entry again if it is to go", "thing", t.key(), "entry", k)
					} else {
						a.log.Error("cluster: this node had removed an entry and took the group's value of it, and the removal could not be noted in cluster.db (table replaced); remove the entry again if it is to go", "thing", t.key(), "entry", k, "err", kerr)
					}
					continue
				}
				if m, seen := marks[k]; seen && !(legacyMark(m) && here && !t.marked(k, m, cur)) {
					continue
				}
				if here && (p.v == nil || !t.same(k, cur, p.v)) {
					if kerr := node.Keep(t.key()+" "+k, cur); kerr == nil {
						a.log.Warn("cluster: this node takes the group's value of an entry both held; its own is kept in cluster.db (table replaced)", "thing", t.key(), "entry", k)
					} else {
						a.log.Error("cluster: this node took the group's value of an entry both held, and its own could not be kept in cluster.db (table replaced)", "thing", t.key(), "entry", k, "err", kerr)
					}
				}
			}
			a.log.Info("cluster: took a change of another node", "thing", t.key(), "from", from, "entries", len(pending))
		}
		if blob, err = t.read(ctx); err != nil {
			a.sharedDue.Store(true)
			return
		}
		if local, err = t.codec.split(blob); err != nil {
			a.sharedDue.Store(true)
			return
		}
		for k := range pending {
			if v, ok := stored[k]; ok {
				a.setMark(t, k, v)
			} else {
				a.dropMark(t, k)
			}
		}
		changed = true
	}

	// What changed on this node. Before its first sync a node publishes
	// nothing: it does not know yet what the group holds.
	if synced && t.hold != nil && !a.firstKeysDone && len(local) > 0 {
		// Made on every node at its first start and meant to be one for
		// the group: the node that keeps the group's tasks hands its own
		// over, the others wait for it. Once each of these entries was in
		// step, or the wait is over, the thing is handed over like any
		// other: what changes later (the rotation of the keys, run once for
		// the group) leaves at once. Each of them, not one: they arrive one
		// by one, and a node that took the first and then handed over the
		// rest of its own mixed two sets of keys.
		own := false
		for k := range local {
			if _, seen := marks[k]; !seen && t.first(k) {
				own = true
				break
			}
		}
		if own && t.hold() {
			a.sharedDue.Store(true)
			synced = false
		} else {
			a.firstKeysDone = true
		}
	}
	if synced {
		name := node.Name()
		sent := 0
		for k, v := range local {
			if deferred[k] {
				continue
			}
			h := t.mark(k, v)
			if marks[k] == h {
				// In step. The bytes may have changed all the same (the same
				// value in another order of fields): the mark for
				// 0.1.0-alpha.15 follows them, or that version would publish
				// the entry as changed after a rollback.
				if b := sum(v); base[k] != b {
					base[k] = b
					savedBase = true
				}
				continue
			}
			// The record that is the state of the entry says the same
			// already: nothing changed here.
			if rec, err := a.entryRecord(t, k); err == nil && rec != nil && !rec.Deleted {
				if p, ok := entryValue(rec); ok && t.same(k, p.v, v) {
					a.setMark(t, k, v)
					changed = true
					continue
				}
			}
			if sent >= maxEntryPublishes {
				a.sharedDue.Store(true) // the rest with the next look
				break
			}
			if len(k) > contract.MaxEntryKey || len(v) > contract.MaxData/4*3-2048 {
				ratelog.Warn(a.log, "cluster: an entry is too large to share, it holds on this node only", "thing", t.key(), "bytes", len(v))
				a.setMark(t, k, v)
				changed = true
				continue
			}
			if _, err := node.Publish(t.class, contract.EntryID(t.id, k), contract.NewValue(k, v, name), false, time.Time{}); err != nil {
				ratelog.Warn(a.log, "cluster: change not handed to the group (it holds on this node)", "thing", t.key(), "err", err)
				a.sharedDue.Store(true)
				break
			}
			a.setMark(t, k, v)
			changed = true
			sent++
		}
		for k := range marks {
			if _, ok := local[k]; ok || deferred[k] {
				continue
			}
			if sent >= maxEntryPublishes {
				a.sharedDue.Store(true)
				break
			}
			// Gone on this node: a tombstone, so it is gone on every node.
			if _, err := node.Publish(t.class, contract.EntryID(t.id, k), &contract.Value{K: k, Node: name}, true, time.Now().Add(entryTombstoneKeep)); err != nil {
				ratelog.Warn(a.log, "cluster: removal not handed to the group (it holds on this node)", "thing", t.key(), "err", err)
				a.sharedDue.Store(true)
				break
			}
			a.dropMark(t, k)
			changed = true
			sent++
		}
	}
	if savedBase && !changed {
		a.saveMarks(t)
	}
	if changed {
		a.saveMarks(t)
		// What this round wrote is looked at once more: the value it stored
		// may differ from what it was handed (a node validates and may keep
		// its own), and the state of the node changed for the fingerprint.
		a.sharedDue.Store(true)
		a.stateGen.Add(1)
	}
}

// deferEntry puts an entry of another node back among the notes, for the
// next round. A note that arrived meanwhile stands. Called with sharedMu
// held.
func (a *App) deferEntry(t sharedThing, k string, p pendingEntry) {
	if a.sharedPending[t.key()] == nil {
		a.sharedPending[t.key()] = map[string]pendingEntry{}
	}
	if _, newer := a.sharedPending[t.key()][k]; !newer {
		a.sharedPending[t.key()][k] = p
	}
	a.sharedDue.Store(true)
}

// classState returns the records of the class of a thing as this node
// holds them.
func (a *App) classState(t sharedThing) ([]*contract.Record, error) {
	if a.sharedState != nil {
		return a.sharedState(t.key())
	}
	return a.Cluster.State(t.class)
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
	set, del := map[string][]byte{}, []string{}
	gone := map[string][]byte{} // what this node gives up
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
