package internal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/firewall"
	group "github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// The group in the dashboard (ADR-0010): the mode this gateway runs in,
// the members as this node sees them, and a hint when the configuration of
// the nodes differs. Everything is read from this node; the answer to the
// dashboard asks no other node.

const (
	tellConfig = "config"
	// configTellEvery is how often a node tells the others its versions;
	// configFresh is how long the last word of a node counts.
	configTellEvery = 5 * time.Second
	configFresh     = time.Minute
	// vitalsFresh is how long the vitals a node told are shown.
	vitalsFresh = 20 * time.Second
	// Bounds of what a node is told.
	maxVersionText = 128
)

// nodeVersions is what a gateway tells the others about itself: the version
// of its configuration and of its build. A hint for the operator; nothing
// is decided by it and no configuration travels.
type nodeVersions struct {
	Config string `json:"config"`
	// Sites is a keyed hash of the websites and the options of Caddy (ownSitesVersion). Absent
	// from a node of an older build and from one that does not know its sites: nothing is
	// concluded then.
	Sites   string `json:"sites,omitempty"`
	Version string `json:"version"`
	// Vitals: how the node is doing right now, for the page of the group.
	// Absent from a node of an older build.
	Vitals *group.GroupVitals `json:"vitals,omitempty"`
	// Now is the clock of the node when it sent this, so the others see
	// how far the clocks are apart. Absent from a node of an older build.
	Now string `json:"now,omitempty"`
	// State: per class a keyed hash of what is in force on the node
	// (fingerprint.go). Absent from a node of an older build.
	State map[string]string `json:"state,omitempty"`
	// StateAt: the points the hashes of State were computed at, per class
	// and for the vector ("v"); a class without a point is not compared
	// (fingerprint.go). Absent from a node of an older build.
	StateAt map[string]string `json:"state_at,omitempty"`
	// Modules: the modules of its build (status_modules.go). Absent from a node of an older
	// build, and from a word that would be too long with them.
	Modules []string `json:"modules,omitempty"`
}

// sameConfig reports whether two gateways run the same settings and the same sites. When one of
// them does not say what its sites are, only the settings count.
func (v nodeVersions) sameConfig(own nodeVersions) bool {
	return v.Config == own.Config && (v.Sites == own.Sites || v.Sites == "" || own.Sites == "")
}

type toldVersions struct {
	nodeVersions
	at time.Time
	// skew is the sender's clock minus this node's at the moment the word
	// arrived (the time on the way counts in, a few milliseconds); hasSkew
	// is false when the sender named no time.
	skew    time.Duration
	hasSkew bool
	// noted, notedSkew: what was last written into the node's store.
	noted     time.Time
	notedSkew time.Duration
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

const (
	// clockSkewHint is from where the dashboard names a clock that is off:
	// "the later change wins" needs clocks that agree within seconds.
	clockSkewHint = 10 * time.Second
	// maxClockSkew bounds what a node says about its clock.
	maxClockSkew = 366 * 24 * time.Hour
)

type groupVersions struct {
	mu   sync.Mutex
	told map[string]toldVersions
}

// notComparedSettings are the settings that differ from node to node by design. The page of the
// settings has the same list, by the names of the Caddyfile: meantToDiffer in
// feature/settings_introspection/internal/comparison.go.
var notComparedSettings = []string{"node_name", "data_dir", "health",
	"modules.bots.robots_upstream", "modules.metrics.listen", "modules.cluster.listen",
	"modules.cluster.advertise", "modules.cluster.allow_public_listen"}

// notComparedModules are the modules whose settings the nodes of a group do not compare: they
// open a listener or do work for one node only.
var notComparedModules = []string{"agent_api", "audit_log", "dashboard", "export", "integration_api", "server_check"}

// groupConfigVersion is the config version a node tells its group: SHA-256 over the settings of
// the gateway and its modules (SchildCore.SettingsJSON) without notComparedSettings and
// notComparedModules, with cluster.peers in order, and over rules.d.
func groupConfigVersion(settingsJSON []byte, localRules string) string {
	var settings map[string]any
	_ = json.Unmarshal(settingsJSON, &settings) // the core made it
	modulesOfNode, _ := settings["modules"].(map[string]any)
	for _, name := range notComparedModules {
		delete(modulesOfNode, name)
	}
	for _, path := range notComparedSettings {
		deleteSetting(settings, path)
	}
	group, _ := modulesOfNode["cluster"].(map[string]any)
	if peers, ok := group["peers"].([]any); ok {
		slices.SortFunc(peers, func(x, y any) int { return strings.Compare(fmt.Sprint(x), fmt.Sprint(y)) })
	}
	h := sha256.New()
	compared, _ := json.Marshal(settings) // the keys of a map come in order
	h.Write(compared)
	h.Write([]byte{0})
	h.Write([]byte(localRules))
	return hex.EncodeToString(h.Sum(nil))
}

// deleteSetting deletes the value at path, and a block that is empty then.
func deleteSetting(settings map[string]any, path string) {
	name, rest, inBlock := strings.Cut(path, ".")
	if !inBlock {
		delete(settings, name)
		return
	}
	block, ok := settings[name].(map[string]any)
	if !ok {
		return
	}
	deleteSetting(block, rest)
	if len(block) == 0 {
		delete(settings, name)
	}
}

// startGroupVersions tells the other gateways this node's versions and
// keeps what they tell.
func (s *ClusterState) startGroupVersions(ctx context.Context) {
	s.groupVersions.told = map[string]toldVersions{}
	s.node.OnTell(tellConfig, func(from string, body []byte) {
		var v nodeVersions
		if len(body) > maxConfigWord || json.Unmarshal(body, &v) != nil || !hexText(v.Config, 64) || len(v.Version) > maxVersionText {
			return
		}
		if !hexText(v.Sites, 2*sitesVersionBytes) {
			v.Sites = ""
		}
		v.Vitals = cleanVitals(v.Vitals, time.Now())
		v.State = cleanState(v.State)
		v.StateAt = cleanStatePoints(v.StateAt)
		v.Modules = cleanModules(v.Modules)
		// Compared now, at the moment the word describes.
		defer s.noteMemberState(context.Background(), from, v.State, v.StateAt)
		s.groupVersions.mu.Lock()
		defer s.groupVersions.mu.Unlock()
		// The mesh takes a Tell from members only; the map is bounded all
		// the same.
		if _, ok := s.groupVersions.told[from]; !ok && len(s.groupVersions.told) >= 4*clusterMaxGateways {
			return
		}
		told := toldVersions{nodeVersions: v, at: time.Now()}
		if t, err := time.Parse(time.RFC3339Nano, v.Now); err == nil {
			if d := t.Sub(told.at); d > -maxClockSkew && d < maxClockSkew {
				told.skew, told.hasSkew = d, true
			}
		}
		// Kept in the store too, for `schild cluster status`: when it moved
		// by a second or more, and once a minute at least.
		if prev, ok := s.groupVersions.told[from]; told.hasSkew && (!ok || !prev.hasSkew || told.at.Sub(prev.noted) > time.Minute || absDur(told.skew-prev.notedSkew) >= time.Second) {
			if s.node.NoteClock(from, told.skew) == nil {
				told.noted, told.notedSkew = told.at, told.skew
			}
		} else if ok {
			told.noted, told.notedSkew = prev.noted, prev.notedSkew
		}
		s.groupVersions.told[from] = told
	})
	s.loop("cluster-versions", tick(configTellEvery, func() {
		if s.node.Removed() {
			return
		}
		s.watchState(ctx)
		s.tellVersions(ctx)
		s.groupVersions.mu.Lock()
		for id := range s.groupVersions.told {
			if !s.node.IsMember(id) {
				delete(s.groupVersions.told, id)
			}
		}
		s.groupVersions.mu.Unlock()
	}))
}

// tellVersions tells the gateways this node reaches its versions and how
// it is doing.
func (s *ClusterState) tellVersions(ctx context.Context) {
	node := s.node
	if !s.running.Load() || node.Removed() {
		return
	}
	body, err := configWord(s.ownVersions())
	if err != nil {
		return
	}
	node.Tell(ctx, tellConfig, body)
}

// waitForBalancer waits for delay. The balancer sees the readiness in that
// time and sends new connections elsewhere, before a single one is refused.
func (s *ClusterState) waitForBalancer(delay time.Duration) {
	s.core.Log.Info("cluster: this node left traffic (readiness 503), it stops when the balancer had time to see it", "delay", delay.String())
	<-time.After(delay)
}

// Leave marks this node as leaving traffic and says so to the group
// at once: the loop that tells every five seconds may have ended by then.
func (s *ClusterState) Leave() {
	s.draining.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s.tellVersions(ctx)
}

const clusterMaxGateways = 16

func hexText(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *ClusterState) ownVersions() nodeVersions {
	now := time.Now()
	v := nodeVersions{Version: buildinfo.String(), Config: s.ownConfigVersion(), Sites: s.ownSitesVersion(), Vitals: s.ownVitals(now), Now: now.UTC().Format(time.RFC3339Nano),
		Modules: s.modulesOfBuild()}
	s.stateWatch.mu.Lock()
	if own := s.stateWatch.own; own != nil {
		v.State = make(map[string]string, len(own.hashes))
		for class, h := range own.hashes {
			v.State[class] = h
		}
		v.StateAt = make(map[string]string, len(own.points))
		for key, p := range own.points {
			v.StateAt[key] = p
		}
	}
	s.stateWatch.mu.Unlock()
	return v
}

// ownVitals is how this node is doing right now: whether the balancer may
// send it traffic, and what the modules measured of the last minute. Nothing of it is
// stored or decided on.
func (s *ClusterState) ownVitals(now time.Time) *group.GroupVitals {
	v := &group.GroupVitals{At: stamp(now), Service: "not_ready", StartedAt: stamp(s.core.Started)}
	connected := s.connected.Load()
	switch {
	case s.draining.Load():
		v.Service = "draining"
	case connected.hotPath.Ready():
		v.Service = "ready"
	}
	for _, module := range connected.vitals {
		module.AddVitals(v, now)
	}
	return cleanVitals(v, now)
}

// cleanVitals bounds what another node said of itself: a value outside its
// range is dropped, the time is the one of this node. Nil for a word that
// names no known service state.
func cleanVitals(v *group.GroupVitals, now time.Time) *group.GroupVitals {
	if v == nil || (v.Service != "ready" && v.Service != "draining" && v.Service != "not_ready") {
		return nil
	}
	out := group.GroupVitals{At: stamp(now), Service: v.Service}
	if t, err := time.Parse(time.RFC3339, v.StartedAt); err == nil && !t.After(now.Add(time.Minute)) {
		out.StartedAt = stamp(t)
	}
	if v.RequestsPerS >= 0 && v.RequestsPerS < 1e9 {
		out.RequestsPerS = v.RequestsPerS
	}
	ratio := func(p *float64) *float64 {
		if p == nil || !(*p >= 0 && *p <= 1) {
			return nil
		}
		r := *p
		return &r
	}
	out.StoppedShare, out.CPUUsage, out.MemoryUsedRatio, out.DiskUsedRatio = ratio(v.StoppedShare), ratio(v.CPUUsage), ratio(v.MemoryUsedRatio), ratio(v.DiskUsedRatio)
	if p := v.LatencyP95MS; p != nil && *p >= 0 && *p < 1e7 {
		ms := *p
		out.LatencyP95MS = &ms
	}
	return &out
}

// Status is what the dashboard shows of the mode this gateway runs in
// (getGroupStatus). A gateway without the block cluster never comes here.
func (s *ClusterState) Status() group.GroupStatus {
	now := time.Now()
	node := s.node
	if !s.running.Load() { // only before Start
		return group.GroupStatus{Mode: "single", State: "no_group", GeneratedAt: stamp(now)}
	}
	st, err := node.Live()
	if err != nil {
		s.core.Log.Warn("cluster: status not read", "err", err)
		st = nil
	}
	out := group.GroupStatus{Mode: "group", GeneratedAt: stamp(now), Group: node.Group(),
		Node: &group.GroupNode{ID: node.ID(), Name: node.Name(), Role: contract.RoleGateway}}
	if st == nil {
		out.State = "interrupted"
		return out
	}
	own := s.ownVersions()
	told := s.toldSnapshot()
	members, others, reached, differing := s.groupMemberRows(st, own, told, now)
	out.Members = members
	out.State = s.groupState(node, others, reached, now)
	s.fillGroupShared(&out, st, own, differing)
	return out
}

// groupMemberRows is the members as this node sees them, the removed ones
// last, bounded to what the dashboard shows. others counts every member but
// this node, reached those it reaches (in step). differing names the gateways
// whose configuration differs from that of this node.
func (s *ClusterState) groupMemberRows(st *mesh.Status, own nodeVersions, told map[string]toldVersions, now time.Time) (members []group.GroupMember, others, reached int, differing []string) {
	gateways, removed := []group.GroupMember{}, []group.GroupMember{}
	modules := map[string][]string{}
	for _, m := range st.Members {
		row := group.GroupMember{ID: m.ID, Name: m.Member.Name, Role: m.Member.Role, Address: m.Member.Address,
			LastOut: stampPtr(m.OutOK), LastIn: stampPtr(m.InOK)}
		switch {
		case m.Removed:
			row.State, row.LastOut, row.LastIn = "removed", nil, nil
			removed = append(removed, row)
			continue
		case m.Self:
			row.State, row.Version, row.Config, row.Vitals = "self", own.Version, "same", own.Vitals
			modules[m.ID] = own.Modules
			gateways = append(gateways, row)
			continue
		}
		others++
		behind := int(m.Behind)
		row.Behind = &behind
		switch {
		case m.Error != "":
			row.State, row.Error = "unreachable", firewall.OneLine(m.Error, 300)
		case m.OutOK.IsZero() || now.Sub(m.OutOK) > 15*time.Second:
			row.State = "no_contact"
		default:
			row.State = "ok"
		}
		if s.fillMemberTold(&row, m.ID, own, told, now) {
			differing = append(differing, row.Name)
		}
		if v := told[m.ID]; now.Sub(v.at) < configFresh {
			modules[m.ID] = v.Modules
		}
		if row.State == "ok" {
			reached++
		}
		gateways = append(gateways, row)
	}
	fillMissingModules(gateways, modules)
	members = append(gateways, removed...)
	if len(members) > group.MaxGroupMembers {
		members = members[:group.MaxGroupMembers]
	}
	return members, others, reached, differing
}

// fillMemberTold fills what another gateway told this node of itself into the
// row of a member. True says its configuration differs from that of this node.
func (s *ClusterState) fillMemberTold(row *group.GroupMember, id string, own nodeVersions, told map[string]toldVersions, now time.Time) bool {
	v, ok := told[id]
	if !ok {
		row.Config = "unknown"
		return false
	}
	row.Version = v.Version
	if now.Sub(v.at) < vitalsFresh {
		row.Vitals = v.Vitals
	}
	if v.hasSkew && now.Sub(v.at) < configFresh {
		ms := v.skew.Milliseconds()
		row.ClockSkewMS = &ms
	}
	row.SharedState = s.memberState(id, v.State, row.State == "ok" && now.Sub(v.at) < vitalsFresh, now)
	row.Config = "unknown"
	if now.Sub(v.at) < configFresh && own.Config != "" {
		row.Config = "same"
		if !v.sameConfig(own) {
			row.Config = "differs"
			return true
		}
	}
	return false
}

// groupState is how the group stands as this node sees it: how many of the
// other members it reaches, and whether it is in step itself.
func (s *ClusterState) groupState(node *mesh.Node, others, reached int, now time.Time) string {
	switch {
	case node.Removed():
		return "removed"
	case others > 0 && reached == 0:
		if !node.Synced() && now.Sub(s.core.Started) < firstSyncWait() {
			return "syncing"
		}
		return "interrupted"
	case !node.Synced():
		return "syncing"
	case reached < others:
		return "degraded"
	default:
		return "active"
	}
}

// fillGroupShared adds what the group holds in common, how far the records
// of the others have come, and the hint on a configuration that differs.
func (s *ClusterState) fillGroupShared(out *group.GroupStatus, st *mesh.Status, own nodeVersions, differing []string) {
	out.Shared = &group.GroupShared{Blocks: s.groupBlockCount(), Settings: st.Records[contract.ClassSettings], Access: st.Records[contract.ClassAccess],
		Logins: st.Records[contract.ClassLogins]}
	out.Counters = &group.GroupCounters{Taken: st.Counters["applied"], Refused: st.Counters["rejected"], Deferred: st.Counters["deferred"], Unread: st.Counters["unread"]}
	out.Replaced = &st.Replaced
	if len(own.Config) < 12 {
		return
	}
	if differing == nil {
		differing = []string{}
	}
	sort.Strings(differing)
	if len(differing) > clusterMaxGateways {
		differing = differing[:clusterMaxGateways]
	}
	out.Config = &group.GroupConfig{Version: own.Config[:12], Differing: differing}
}

// toldSnapshot copies what the others told this node.
func (s *ClusterState) toldSnapshot() map[string]toldVersions {
	s.groupVersions.mu.Lock()
	defer s.groupVersions.mu.Unlock()
	told := make(map[string]toldVersions, len(s.groupVersions.told))
	for id, v := range s.groupVersions.told {
		told[id] = v
	}
	return told
}

// Erased tells the group that an address was erased here, waits a
// moment for the gateways to say they hold the erasure and names them.
func (s *ClusterState) Erased(ctx context.Context, ip netip.Addr, keepIncidents bool) *group.ErasureNodes {
	node := s.node
	if !s.running.Load() {
		return nil
	}
	out := &group.ErasureNodes{Reached: []string{node.Name()}, Open: []string{}}
	seq := s.publishErasure(ip, keepIncidents)
	if seq == 0 {
		// Not handed over (the log says so): no other node holds it.
		_, open := node.Acked(^uint64(0))
		out.Open = append(out.Open, open...)
		return out
	}
	node.WaitAcked(ctx, seq, 2*time.Second)
	reached, open := node.Acked(seq)
	out.Reached = append(out.Reached, reached...)
	out.Open = append(out.Open, open...)
	return out
}

// Reasons are the baseline reasons of the overview that come from
// the group: a gateway this node does not reach, a configuration that
// differs, modules that differ, a clock that is off. Hints for the operator; nothing is decided
// by them.
func (s *ClusterState) Reasons() []string {
	if !s.running.Load() {
		return nil
	}
	st := s.Status()
	var out []string
	if st.State == "degraded" || st.State == "interrupted" {
		out = append(out, "cluster_peers_unreachable")
	}
	if s.clockOut.Load() {
		out = append(out, "cluster_clock_out_of_service")
	}
	if s.stateDiffers(time.Now()) {
		out = append(out, "cluster_state_differs")
	}
	if s.warmFailed.Load() {
		out = append(out, "cluster_counts_not_taken")
	}
	if st.Config != nil && len(st.Config.Differing) > 0 {
		out = append(out, "cluster_config_drift")
	}
	if slices.ContainsFunc(st.Members, func(m group.GroupMember) bool { return len(m.ModulesMissing) > 0 }) {
		out = append(out, "cluster_modules_differ")
	}
	for _, m := range st.Members {
		if m.ClockSkewMS != nil && (*m.ClockSkewMS >= clockSkewHint.Milliseconds() || *m.ClockSkewMS <= -clockSkewHint.Milliseconds()) {
			out = append(out, "cluster_clock_skew")
			break
		}
	}
	return out
}

// ownConfigVersion is the version of the configuration of this gateway. The group compares
// it, and nothing of the files leaves this gateway.
func (s *ClusterState) ownConfigVersion() string {
	return groupConfigVersion(s.core.SettingsJSON(), s.connected.Load().localRules.LocalRulesText())
}

// sitesVersionBytes is how much of the hash a gateway tells.
const sitesVersionBytes = 8

// ownSitesVersion is a hash of the websites and the options of Caddy, "" when schild does not
// know them. They can hold a password that is easy to guess, so the hash has the key of the
// group.
func (s *ClusterState) ownSitesVersion() string {
	digest := s.core.SitesDigest()
	if digest == "" || s.identity.HashKey == nil {
		return ""
	}
	h := hmac.New(sha256.New, s.identity.HashKey[:])
	h.Write([]byte("sites\x00" + digest))
	return hex.EncodeToString(h.Sum(nil)[:sitesVersionBytes])
}

// stamp writes a time as the dashboard API does; stampPtr is nil for the zero time.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func stampPtr(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := stamp(t)
	return &s
}
