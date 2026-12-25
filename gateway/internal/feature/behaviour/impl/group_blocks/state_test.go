package group_blocks

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

func mustKey(t *testing.T, ip string) Key {
	t.Helper()
	k, _ := keyOf(netip.MustParseAddr(ip))
	if !k.IsValid() {
		t.Fatalf("invalid key for %q", ip)
	}
	return k
}

func makeBlockRecord(t *testing.T, origin string, incident decisions.Incident, ip string, bits int, source decisions.Source, since, until time.Time, node string) *contract.Record {
	t.Helper()
	payload, err := json.Marshal(&contract.IncidentBlock{
		Client:    ip,
		Bits:      bits,
		Scope:     contract.ScopeGateway,
		Source:    source,
		Level:     1,
		Since:     contract.TimeText(since),
		Until:     contract.TimeText(until),
		DurationS: max(int(until.Sub(since)/time.Second), 1),
		EventID:   "evt-1",
		NetClass:  netclass.Hosting,
		Node:      node,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &contract.Record{
		Class:   contract.ClassIncidentBlocks,
		ID:      incident.String(),
		Origin:  origin,
		Expires: contract.TimeText(until),
		Data:    base64.StdEncoding.EncodeToString(payload),
	}
}

func TestKeyOfAndParseClientKey(t *testing.T) {
	t.Parallel()

	k4, b4 := keyOf(netip.MustParseAddr("203.0.113.10"))
	if !k4.IsValid() || b4 != 32 || k4.Addr().String() != "203.0.113.10" {
		t.Fatalf("KeyOf IPv4 = (%v, %d), want 203.0.113.10/32", k4, b4)
	}

	// IPv4-mapped IPv6 unmaps to IPv4 /32.
	km, bm := keyOf(netip.MustParseAddr("::ffff:203.0.113.10"))
	if km != k4 || bm != 32 {
		t.Fatalf("KeyOf IPv4-mapped = (%v, %d), want %v/32", km, bm, k4)
	}

	// IPv6 collapses to /64 prefix.
	k6, b6 := keyOf(netip.MustParseAddr("2001:db8:1:2::cafe"))
	if !k6.IsValid() || b6 != 64 || k6.String() != "2001:db8:1:2::/64" {
		t.Fatalf("KeyOf IPv6 = (%v, %d), want 2001:db8:1:2::/64", k6, b6)
	}

	if k, b := keyOf(netip.Addr{}); k.IsValid() || b != 0 {
		t.Fatalf("KeyOf invalid = (%v, %d), want invalid/0", k, b)
	}

	cases := []struct {
		s    string
		bits int
		ok   bool
	}{
		{"203.0.113.10", 32, true},
		{"203.0.113.10", 64, false},
		{"2001:db8:1:2::", 64, true},
		{"2001:db8:1:2::1", 64, false}, // not canonical /64 start
		{"2001:db8:1:2::", 32, false},
		{"not-an-ip", 32, false},
	}
	for _, tc := range cases {
		_, ok := parseClientKey(tc.s, tc.bits)
		if ok != tc.ok {
			t.Errorf("ParseClientKey(%q, %d) ok=%v, want %v", tc.s, tc.bits, ok, tc.ok)
		}
	}
}

func TestIsExcepted(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	key := mustKey(t, "203.0.113.20")

	// Broad "behaviour" exception covers scenario, agent, and foreign dashboard,
	// but NOT this node's own manual dashboard block.
	broad := func(_ netip.Addr, src decisions.Source, _ time.Time) bool { return src == decisions.AnyBehaviour }
	if !isExcepted(key, decisions.Behaviour("scan"), true, broad, now) {
		t.Error("expected own scenario block to be excepted by broad behaviour exception")
	}
	if !isExcepted(key, decisions.Agent("tok1"), true, broad, now) {
		t.Error("expected own agent block to be excepted by broad behaviour exception")
	}
	if !isExcepted(key, decisions.Dashboard, false, broad, now) {
		t.Error("expected foreign dashboard block to be excepted by broad behaviour exception")
	}
	if isExcepted(key, decisions.Dashboard, true, broad, now) {
		t.Error("expected own dashboard block NOT to be excepted")
	}

	// Specific source exception matches only its source.
	onlyScan := func(_ netip.Addr, src decisions.Source, _ time.Time) bool { return src == decisions.Behaviour("scan") }
	if !isExcepted(key, decisions.Behaviour("scan"), false, onlyScan, now) {
		t.Error("expected scan to match behaviour:scan exception")
	}
	if isExcepted(key, decisions.Behaviour("brute"), false, onlyScan, now) {
		t.Error("expected brute NOT to match behaviour:scan exception")
	}
	if isExcepted(key, decisions.Behaviour("scan"), false, nil, now) {
		t.Error("expected nil hasException to return false")
	}
}

func TestDecodeBlockRecordValidLiftIDAndHashedBlocks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	rec := makeBlockRecord(t, "node-a", decisions.IncidentOfRecord("AAAA-AAA2"), "203.0.113.30", 32, decisions.Behaviour("scan"), now, now.Add(15*time.Minute), "web-1")

	b, ok := decodeBlockRecord(rec, "node-a")
	if !ok {
		t.Fatal("DecodeBlockRecord failed on valid record")
	}
	if !b.Self || b.Source != decisions.Behaviour("scan") || b.Incident != decisions.IncidentOfRecord("AAAA-AAA2") || b.Duration != 15*time.Minute || b.Node != "web-1" {
		t.Fatalf("unexpected decoded block: %+v", b)
	}

	bForeign, ok := decodeBlockRecord(rec, "node-b")
	if !ok || bForeign.Self {
		t.Fatalf("expected foreign block with Self=false, got %+v (ok=%v)", bForeign, ok)
	}

	if _, ok := decodeBlockRecord(nil, "node-a"); ok {
		t.Error("nil record must not decode")
	}
	wrongClass := *rec
	wrongClass.Class = contract.ClassLifts
	if _, ok := decodeBlockRecord(&wrongClass, "node-a"); ok {
		t.Error("wrong class must not decode")
	}

	if !ValidLiftID(decisions.IncidentOfRecord("AAAA-AAA2")) {
		t.Error("expected AAAA-AAA2 to be a valid lift ID")
	}
	if ValidLiftID(decisions.IncidentOfRecord("no incident number")) || ValidLiftID(decisions.Incident{}) {
		t.Error("expected invalid lift IDs to be rejected")
	}

	// recordLiftExpires uses explicit expiry when present, otherwise now+liftKeep.
	expRec := &contract.Record{Expires: contract.TimeText(now.Add(2 * time.Hour))}
	if got := recordLiftExpires(expRec, now); !got.Equal(now.Add(2 * time.Hour)) {
		t.Errorf("RecordLiftExpires explicit = %v, want %v", got, now.Add(2*time.Hour))
	}
	noExpRec := &contract.Record{Expires: "-"}
	if got := recordLiftExpires(noExpRec, now); !got.Equal(now.Add(liftKeep)) {
		t.Errorf("RecordLiftExpires fallback = %v, want %v", got, now.Add(liftKeep))
	}

	// HashedBlocks filters expired records and returns earliest live expiry.
	recExpired := makeBlockRecord(t, "node-a", decisions.IncidentOfRecord("AAAA-AAA3"), "203.0.113.31", 32, decisions.Dashboard, now.Add(-10*time.Minute), now, "web-1")
	recLater := makeBlockRecord(t, "node-b", decisions.IncidentOfRecord("AAAA-AAA4"), "203.0.113.32", 32, decisions.Dashboard, now, now.Add(30*time.Minute), "web-2")
	ids, ends := HashedBlocks([]*contract.Record{recExpired, recLater, rec}, "node-a", now)
	slices.SortFunc(ids, decisions.Incident.Compare)
	if !slices.Equal(ids, []decisions.Incident{decisions.IncidentOfRecord("AAAA-AAA2"), decisions.IncidentOfRecord("AAAA-AAA4")}) {
		t.Errorf("HashedBlocks ids = %v, want [AAAA-AAA2 AAAA-AAA4]", ids)
	}
	if !ends.Equal(now.Add(15 * time.Minute)) {
		t.Errorf("HashedBlocks ends = %v, want %v", ends, now.Add(15*time.Minute))
	}
}

func TestHoldAndShouldRefuseMatrix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := newState(func() time.Time { return now })

	const selfOrigin, otherOrigin = "origin-self", "origin-other"
	const ip = "203.0.113.40"
	key := mustKey(t, ip)

	// 1. Expired record -> HoldIgnore.
	expired := makeBlockRecord(t, otherOrigin, decisions.IncidentOfRecord("BBBB-AAA2"), ip, 32, decisions.Dashboard, now.Add(-5*time.Minute), now, "web-2")
	if dec := s.Hold(expired, selfOrigin, HoldOptions{}); dec.Action != HoldIgnore {
		t.Fatalf("expired record action = %v, want HoldIgnore", dec.Action)
	}

	// 2. Normal foreign record -> HoldStored, NewForeign=true.
	fresh := makeBlockRecord(t, otherOrigin, decisions.IncidentOfRecord("BBBB-AAA3"), ip, 32, decisions.Dashboard, now, now.Add(15*time.Minute), "web-2")
	dec := s.Hold(fresh, selfOrigin, HoldOptions{})
	if dec.Action != HoldStored || !dec.NewForeign || s.HeldCount() != 1 || !s.IncidentKnown(decisions.IncidentOfRecord("BBBB-AAA3")) {
		t.Fatalf("fresh foreign record: dec=%+v held=%d known=%v", dec, s.HeldCount(), s.IncidentKnown(decisions.IncidentOfRecord("BBBB-AAA3")))
	}

	// 3. Re-applying same incident -> HoldStored, NewForeign=false.
	dec = s.Hold(fresh, selfOrigin, HoldOptions{})
	if dec.Action != HoldStored || dec.NewForeign {
		t.Fatalf("duplicate foreign record: dec=%+v, want HoldStored with NewForeign=false", dec)
	}

	// 4. Cluster-lifted record -> HoldDropAndLift and removed from held; ShouldRefuse=true.
	isLifted := func(id decisions.Incident) bool { return id == decisions.IncidentOfRecord("BBBB-AAA3") }
	if !s.ShouldRefuse(fresh, selfOrigin, isLifted) {
		t.Error("ShouldRefuse must return true for lifted incident")
	}
	dec = s.Hold(fresh, selfOrigin, HoldOptions{Lifted: isLifted})
	if dec.Action != HoldDropAndLift || s.HeldCount() != 0 {
		t.Fatalf("lifted record: dec=%+v held=%d", dec, s.HeldCount())
	}

	// 5. Foreign record with local LiftNoted -> HoldDropAndLift without calling TryLiftReleased.
	calledTry := false
	dec = s.Hold(fresh, selfOrigin, HoldOptions{
		LiftNoted:       func(id decisions.Incident) bool { return id == decisions.IncidentOfRecord("BBBB-AAA3") },
		TryLiftReleased: func(*Block) bool { calledTry = true; return true },
	})
	if dec.Action != HoldDropAndLift || calledTry {
		t.Fatalf("lift-noted foreign record: dec=%+v calledTry=%v", dec, calledTry)
	}

	// 6. Foreign record covered by prior local release:
	//    a) TryLiftReleased succeeds -> HoldDropAndLift.
	releaseTime := now.Add(5 * time.Second)
	s.NoteReleasedAt(key, releaseTime)
	now = releaseTime
	dec = s.Hold(fresh, selfOrigin, HoldOptions{
		TryLiftReleased: func(*Block) bool { return true },
	})
	if dec.Action != HoldDropAndLift || s.HeldCount() != 0 {
		t.Fatalf("release-covered (lift noted): dec=%+v held=%d", dec, s.HeldCount())
	}

	//    b) TryLiftReleased fails -> block is held as fallback so operator can still release it.
	dec = s.Hold(fresh, selfOrigin, HoldOptions{
		TryLiftReleased: func(*Block) bool { return false },
	})
	if dec.Action != HoldStored || !dec.NewForeign || s.HeldCount() != 1 {
		t.Fatalf("release-covered (lift failed): dec=%+v held=%d", dec, s.HeldCount())
	}

	// 7. Foreign record started in the same second as release is NOT covered -> HoldStored.
	sameSec := makeBlockRecord(t, otherOrigin, decisions.IncidentOfRecord("BBBB-AAA4"), ip, 32, decisions.Dashboard, releaseTime, releaseTime.Add(15*time.Minute), "web-2")
	calledTry = false
	dec = s.Hold(sameSec, selfOrigin, HoldOptions{
		TryLiftReleased: func(*Block) bool { calledTry = true; return true },
	})
	if dec.Action != HoldStored || calledTry {
		t.Fatalf("same-second record after release: dec=%+v calledTry=%v", dec, calledTry)
	}

	// 8. Erased client -> HoldDropAndForget and ShouldRefuse=true.
	s.NoteErased(key, now, now.Add(time.Hour))
	if !s.ShouldRefuse(sameSec, selfOrigin, nil) {
		t.Error("ShouldRefuse must return true for erased client block within MaxClockAhead")
	}
	dec = s.Hold(sameSec, selfOrigin, HoldOptions{})
	if dec.Action != HoldDropAndForget || s.Held(decisions.IncidentOfRecord("BBBB-AAA4")) != nil {
		t.Fatalf("erased record: dec=%+v held=%v", dec, s.Held(decisions.IncidentOfRecord("BBBB-AAA4")))
	}

	// 9. Block strictly after erasure + MaxClockAhead stands.
	afterErase := makeBlockRecord(t, otherOrigin, decisions.IncidentOfRecord("BBBB-AAA5"), ip, 32, decisions.Dashboard, now.Add(contract.MaxClockAhead+2*time.Second), now.Add(30*time.Minute), "web-2")
	if s.ShouldRefuse(afterErase, selfOrigin, nil) {
		t.Error("ShouldRefuse must return false for block strictly after erasure+MaxClockAhead")
	}
	dec = s.Hold(afterErase, selfOrigin, HoldOptions{})
	if dec.Action != HoldStored || !dec.NewForeign {
		t.Fatalf("post-erasure record: dec=%+v", dec)
	}
}

func TestSelectToStartWinnerAndTieBreak(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := newState(func() time.Time { return now })
	key := mustKey(t, "203.0.113.50")

	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("CCCC-AAA9"), Source: decisions.Behaviour("scan"), Until: now.Add(20 * time.Minute)})
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("CCCC-AAA2"), Source: decisions.Behaviour("scan"), Until: now.Add(20 * time.Minute)})
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("CCCC-AAA1"), Source: decisions.Behaviour("scan"), Until: now.Add(10 * time.Minute)})
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("CCCC-AAA0"), Source: decisions.Behaviour("scan"), Until: now.Add(-1 * time.Minute)})

	// Latest Until wins (20m), tie-broken by smallest incident ID (CCCC-AAA2 < CCCC-AAA9).
	got := s.SelectToStart(key, StartOptions{})
	if got == nil || got.Incident != decisions.IncidentOfRecord("CCCC-AAA2") {
		t.Fatalf("SelectToStart = %+v, want CCCC-AAA2", got)
	}

	// If CCCC-AAA2 is lift-noted, CCCC-AAA9 wins.
	got = s.SelectToStart(key, StartOptions{
		LiftNoted: func(id decisions.Incident) bool { return id == decisions.IncidentOfRecord("CCCC-AAA2") },
	})
	if got == nil || got.Incident != decisions.IncidentOfRecord("CCCC-AAA9") {
		t.Fatalf("SelectToStart with liftNoted = %+v, want CCCC-AAA9", got)
	}

	// Exception skips scenario blocks, but allows own dashboard block.
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("CCCC-DASH"), Source: decisions.Dashboard, Until: now.Add(5 * time.Minute), Self: true})
	got = s.SelectToStart(key, StartOptions{
		HasException: func(_ netip.Addr, src decisions.Source, _ time.Time) bool { return src == decisions.AnyBehaviour },
	})
	if got == nil || got.Incident != decisions.IncidentOfRecord("CCCC-DASH") {
		t.Fatalf("SelectToStart under exception = %+v, want own dashboard block CCCC-DASH", got)
	}
}

func TestReleaseMemoryBoundariesAndCap(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := newState(func() time.Time { return base })
	key := mustKey(t, "203.0.113.60")

	s.NoteReleased(key)
	// Strictly earlier second is covered.
	if !s.ReleasedBeforeAt(key, base.Add(-1*time.Second), base) {
		t.Error("expected block in previous second to be covered by release")
	}
	// Same second (even earlier nanosecond) is NOT covered because records carry whole seconds.
	if s.ReleasedBeforeAt(key, base.Add(-200*time.Millisecond), base) {
		t.Error("expected block in same second NOT to be covered by release")
	}
	// Expiry at releaseKeep.
	if !s.ReleasedBeforeAt(key, base.Add(-time.Second), base.Add(releaseKeep-time.Nanosecond)) {
		t.Error("expected release to remain active just before ReleaseKeep")
	}
	if s.ReleasedBeforeAt(key, base.Add(-time.Second), base.Add(releaseKeep)) {
		t.Error("expected release to expire at ReleaseKeep")
	}

	// Eviction at releasesMax: oldest entry is evicted.
	s2 := newState(nil)
	for i := 0; i < releasesMax+5; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		s2.NoteReleasedAt(mustKey(t, ip), base.Add(time.Duration(i)*time.Millisecond))
	}
	if got := s2.ReleasedCount(); got != releasesMax {
		t.Fatalf("ReleasedCount = %d, want %d", got, releasesMax)
	}
	// Entry 0 was oldest and must have been evicted; latest entry must still exist.
	if s2.ReleasedBeforeAt(mustKey(t, "198.18.0.0"), base.Add(-time.Second), base.Add(time.Hour)) {
		t.Error("expected oldest release entry to be evicted")
	}
	lastIP := fmt.Sprintf("198.18.%d.%d", (releasesMax+4)/256, (releasesMax+4)%256)
	if !s2.ReleasedBeforeAt(mustKey(t, lastIP), base.Add(-time.Second), base.Add(time.Hour)) {
		t.Error("expected newest release entry to remain")
	}
}

func TestErasureClockBoundPruneAndApply(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := newState(func() time.Time { return at })
	key := mustKey(t, "203.0.113.77")

	s.NoteErased(key, at, at.Add(time.Hour))
	// Older erasure must not overwrite newer.
	s.NoteErased(key, at.Add(-time.Minute), at.Add(2*time.Hour))

	// Deciding node (sub-second since) and receiving node (whole-second since) agree.
	since := at.Add(contract.MaxClockAhead + 300*time.Millisecond) // 10:01:00.800 -> truncated 10:01:00 <= 10:01:00.500
	if !s.ErasedBefore(key, since) || !s.ErasedBefore(key, since.Truncate(time.Second)) {
		t.Error("both sub-second and whole-second since within MaxClockAhead must count as erased")
	}
	if s.ErasedBefore(key, at.Add(contract.MaxClockAhead+time.Second+500*time.Millisecond)) {
		t.Error("block in the second after MaxClockAhead must not count as erased")
	}

	// ApplyErasure drops blocks covered by erasure and keeps newer ones.
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("ERAS-OLD1"), Since: at.Add(-time.Minute), Until: at.Add(2 * time.Hour)})
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("ERAS-NEW1"), Since: at.Add(contract.MaxClockAhead + 2*time.Second), Until: at.Add(2 * time.Hour)})
	dropped := s.ApplyErasure(key)
	if len(dropped) != 1 || dropped[0].Incident != decisions.IncidentOfRecord("ERAS-OLD1") {
		t.Fatalf("ApplyErasure dropped %+v, want [ERAS-OLD1]", dropped)
	}
	if s.Held(decisions.IncidentOfRecord("ERAS-OLD1")) != nil || s.Held(decisions.IncidentOfRecord("ERAS-NEW1")) == nil {
		t.Fatalf("after ApplyErasure: old=%v new=%v", s.Held(decisions.IncidentOfRecord("ERAS-OLD1")), s.Held(decisions.IncidentOfRecord("ERAS-NEW1")))
	}

	// pruneErased respects erasurePruneInterval and removes expired entries.
	s.pruneErased(at.Add(30 * time.Second))
	if !s.hasErasures() {
		t.Fatal("erasure should not be pruned before expiry")
	}
	// Still within 1 minute of last prune -> skipped.
	s.pruneErased(at.Add(time.Hour))
	if s.hasErasures() {
		t.Fatal("erasure should be pruned once past both prune interval and expiry")
	}
}

func TestClientIncidentsResolveAndKnownNumbers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := newState(func() time.Time { return now })
	key := mustKey(t, "203.0.113.80")

	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("DDDD-AAA3"), Until: now.Add(10 * time.Minute), Node: "web-1", Self: true})
	s.Put(&Block{Key: key, Bits: 32, Incident: decisions.IncidentOfRecord("DDDD-AAA2"), Until: now.Add(10 * time.Minute), Node: "web-2", Self: false})

	got := s.ClientIncidents(key, decisions.IncidentOfRecord("DDDD-AAA2"))
	if !slices.Equal(got, []decisions.Incident{decisions.IncidentOfRecord("DDDD-AAA2"), decisions.IncidentOfRecord("DDDD-AAA3")}) {
		t.Errorf("ClientIncidents dedup = %v, want [DDDD-AAA2 DDDD-AAA3]", got)
	}
	got = s.ClientIncidents(key, decisions.IncidentOfRecord("DDDD-AAA1"))
	if !slices.Equal(got, []decisions.Incident{decisions.IncidentOfRecord("DDDD-AAA1"), decisions.IncidentOfRecord("DDDD-AAA2"), decisions.IncidentOfRecord("DDDD-AAA3")}) {
		t.Errorf("ClientIncidents merge = %v, want [DDDD-AAA1 DDDD-AAA2 DDDD-AAA3]", got)
	}

	// ResolveIncidentKey priority: engine > held > stored IP.
	otherKey := mustKey(t, "203.0.113.81")
	if k, ok := s.ResolveIncidentKey(decisions.IncidentOfRecord("DDDD-AAA2"), otherKey, true, "203.0.113.82"); !ok || k != otherKey {
		t.Errorf("ResolveIncidentKey engine priority = (%v, %v), want %v", k, ok, otherKey)
	}
	if k, ok := s.ResolveIncidentKey(decisions.IncidentOfRecord("DDDD-AAA2"), Key{}, false, "203.0.113.82"); !ok || k != key {
		t.Errorf("ResolveIncidentKey held priority = (%v, %v), want %v", k, ok, key)
	}
	if k, ok := s.ResolveIncidentKey(decisions.IncidentOfRecord("UNKNOWN"), Key{}, false, "203.0.113.82"); !ok || k != mustKey(t, "203.0.113.82") {
		t.Errorf("ResolveIncidentKey stored fallback = (%v, %v)", k, ok)
	}
	if _, ok := s.ResolveIncidentKey(decisions.IncidentOfRecord("UNKNOWN"), Key{}, false, ""); ok {
		t.Error("ResolveIncidentKey with nothing known must return false")
	}

	// IncidentKnown stays true while lifted even after Remove, and clears on pruneExpired.
	s.NoteLift(decisions.IncidentOfRecord("DDDD-AAA2"), now.Add(5*time.Minute))
	s.Remove(decisions.IncidentOfRecord("DDDD-AAA2"))
	if !s.IncidentKnown(decisions.IncidentOfRecord("DDDD-AAA2")) {
		t.Error("lifted incident must remain known after Remove")
	}
	s.Remove(decisions.IncidentOfRecord("DDDD-AAA3"))
	if s.IncidentKnown(decisions.IncidentOfRecord("DDDD-AAA3")) {
		t.Error("non-lifted incident must be forgotten after Remove")
	}
	s.pruneExpired(now.Add(5 * time.Minute))
	if s.IncidentKnown(decisions.IncidentOfRecord("DDDD-AAA2")) {
		t.Error("expired lift must clear IncidentKnown")
	}
}

func TestReconcileRuleMatrix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := newState(func() time.Time { return now })

	kErased := mustKey(t, "203.0.113.101")
	kLifted := mustKey(t, "203.0.113.102")
	kNoted := mustKey(t, "203.0.113.103")
	kExcepted := mustKey(t, "203.0.113.104")
	kOwnDash := mustKey(t, "203.0.113.105")
	kTakenOrphan := mustKey(t, "203.0.113.106")
	kTakenHeld := mustKey(t, "203.0.113.107")
	kOwnNew := mustKey(t, "203.0.113.108")
	kStartMe := mustKey(t, "203.0.113.109")

	s.NoteErased(kErased, now, now.Add(time.Hour))
	s.NoteLift(decisions.IncidentOfRecord("RECN-LIFT"), now.Add(time.Hour))
	s.Put(&Block{Key: kExcepted, Bits: 32, Incident: decisions.IncidentOfRecord("RECN-EXCP"), Source: decisions.Behaviour("scan"), Until: now.Add(15 * time.Minute)})
	s.Put(&Block{Key: kOwnDash, Bits: 32, Incident: decisions.IncidentOfRecord("RECN-DASH"), Source: decisions.Dashboard, Until: now.Add(15 * time.Minute), Self: true})
	s.Put(&Block{Key: kTakenHeld, Bits: 32, Incident: decisions.IncidentOfRecord("RECN-HOLD"), Source: decisions.Behaviour("scan"), Until: now.Add(15 * time.Minute)})
	s.Put(&Block{Key: kStartMe, Bits: 32, Incident: decisions.IncidentOfRecord("RECN-STRT"), Source: decisions.Behaviour("scan"), Until: now.Add(15 * time.Minute)})
	// Expired held block should be pruned before computing StartClients.
	s.Put(&Block{Key: mustKey(t, "203.0.113.110"), Bits: 32, Incident: decisions.IncidentOfRecord("RECN-EXPD"), Source: decisions.Behaviour("scan"), Until: now.Add(-time.Second)})

	plan := s.Reconcile(ReconcileOptions{
		NodeName:         "web-1",
		LiftsWaiting:     true,
		LiftNoted:        func(id decisions.Incident) bool { return id == decisions.IncidentOfRecord("RECN-NOTE") },
		HasAnyExceptions: true,
		HasException: func(addr netip.Addr, src decisions.Source, _ time.Time) bool {
			return (addr == kExcepted.Addr() || addr == kOwnDash.Addr()) && src == decisions.AnyBehaviour
		},
		Running: []behaviour.Block{
			{Key: kErased, Incident: decisions.IncidentOfRecord("RECN-ERAS"), Source: decisions.Behaviour("scan"), Since: now.Add(-time.Second), Until: now.Add(15 * time.Minute)},
			{Key: kLifted, Incident: decisions.IncidentOfRecord("RECN-LIFT"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute)},
			{Key: kNoted, Incident: decisions.IncidentOfRecord("RECN-NOTE"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute)},
			{Key: kExcepted, Incident: decisions.IncidentOfRecord("RECN-EXCP"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kOwnDash, Incident: decisions.IncidentOfRecord("RECN-DASH"), Source: decisions.Dashboard, Since: now, Until: now.Add(15 * time.Minute), Taken: false},
			{Key: kTakenOrphan, Incident: decisions.IncidentOfRecord("RECN-ORPH"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kTakenHeld, Incident: decisions.IncidentOfRecord("RECN-HOLD"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kOwnNew, Incident: decisions.IncidentOfRecord("RECN-NEW1"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(15 * time.Minute), Level: 2, Duration: 15 * time.Minute, NetClass: netclass.Hosting},
			// Own block whose truncated Until <= now is skipped.
			{Key: mustKey(t, "203.0.113.111"), Incident: decisions.IncidentOfRecord("RECN-TINY"), Source: decisions.Behaviour("scan"), Since: now, Until: now.Add(200 * time.Millisecond)},
		},
	})

	if !slices.Equal(plan.ForgetKeys, []Key{kErased}) {
		t.Errorf("ForgetKeys = %v, want [%v]", plan.ForgetKeys, kErased)
	}
	if !slices.Equal(plan.LiftIncidents, []decisions.Incident{decisions.IncidentOfRecord("RECN-LIFT"), decisions.IncidentOfRecord("RECN-NOTE")}) {
		t.Errorf("LiftIncidents = %v, want [RECN-LIFT RECN-NOTE]", plan.LiftIncidents)
	}
	if !slices.Equal(plan.DropIncidents, []decisions.Incident{decisions.IncidentOfRecord("RECN-EXCP"), decisions.IncidentOfRecord("RECN-ORPH")}) {
		t.Errorf("DropIncidents = %v, want [RECN-EXCP RECN-ORPH]", plan.DropIncidents)
	}
	if len(plan.Publish) != 1 || plan.Publish[0].Block.Incident != decisions.IncidentOfRecord("RECN-NEW1") {
		t.Fatalf("Publish = %+v, want [RECN-NEW1]", plan.Publish)
	}
	if got := plan.Publish[0].Record.Source; got != decisions.Behaviour("scan") {
		t.Errorf("Publish record source = %q, want behaviour:scan", got)
	}
	// kStartMe and kExcepted (dropped from running, still held) are StartClients;
	// kTakenHeld and kOwnDash are running; RECN-EXPD was pruned.
	if !slices.Contains(plan.StartClients, kStartMe) || !slices.Contains(plan.StartClients, kExcepted) || len(plan.StartClients) != 2 {
		t.Errorf("StartClients = %v, want [%v %v]", plan.StartClients, kStartMe, kExcepted)
	}
	if s.Held(decisions.IncidentOfRecord("RECN-EXPD")) != nil {
		t.Error("expired held block was not pruned")
	}

	// ObserveMode produces no StartClients.
	obsPlan := s.Reconcile(ReconcileOptions{NodeName: "web-1", ObserveMode: true})
	if len(obsPlan.StartClients) != 0 {
		t.Errorf("ObserveMode StartClients = %v, want empty", obsPlan.StartClients)
	}
}

func TestReconcilePublishRateAndMaxCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := newState(func() time.Time { return now })

	// 1. Per-tick cap: 60 running own blocks -> 50 published, 10 waiting.
	running := make([]behaviour.Block, blocksPerTick+10)
	for i := range running {
		running[i] = behaviour.Block{
			Key:      mustKey(t, fmt.Sprintf("198.18.1.%d", i+1)),
			Incident: decisions.IncidentOfRecord(fmt.Sprintf("RATE-%04d", i+1)),
			Source:   decisions.Behaviour("scan"),
			Since:    now,
			Until:    now.Add(15 * time.Minute),
			Duration: 15 * time.Minute,
		}
	}
	plan := s.Reconcile(ReconcileOptions{NodeName: "web-1", Running: running})
	if len(plan.Publish) != blocksPerTick || s.Waiting() != 10 {
		t.Fatalf("per-tick cap: published=%d waiting=%d, want %d / 10", len(plan.Publish), s.Waiting(), blocksPerTick)
	}

	// 2. maxBlocks cap: 0 blocks allowed -> nothing published.
	s.Reset()
	s.SetMaxBlocks(0)
	plan = s.Reconcile(ReconcileOptions{NodeName: "web-1", Running: running[:3]})
	if len(plan.Publish) != 0 || s.Waiting() != 3 {
		t.Fatalf("max=0 cap: published=%d waiting=%d, want 0 / 3", len(plan.Publish), s.Waiting())
	}

	// 3. maxBlocks=2 with 1 held -> only 1 published.
	s.Reset()
	s.SetMaxBlocks(2)
	s.Put(&Block{Key: mustKey(t, "198.18.2.1"), Bits: 32, Incident: decisions.IncidentOfRecord("CAP0-0001"), Until: now.Add(15 * time.Minute)})
	plan = s.Reconcile(ReconcileOptions{NodeName: "web-1", Running: running[:3]})
	if len(plan.Publish) != 1 || s.Waiting() != 2 {
		t.Fatalf("max=2 with 1 held: published=%d waiting=%d, want 1 / 2", len(plan.Publish), s.Waiting())
	}
}

func TestConcurrentIncidentKnownAndErasures(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := newState(func() time.Time { return now })
	key := mustKey(t, "203.0.113.200")
	rec := makeBlockRecord(t, "other", decisions.IncidentOfRecord("RACE-AAA2"), "203.0.113.200", 32, decisions.Dashboard, now, now.Add(15*time.Minute), "web-2")

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			s.NoteErased(key, now.Add(time.Duration(i)*time.Millisecond), now.Add(time.Hour))
			s.pruneErased(now.Add(2 * time.Minute))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.ShouldRefuse(rec, "self", nil)
			_ = s.ErasedBefore(key, now)
			_ = s.hasErasures()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.IncidentKnown(decisions.IncidentOfRecord("RACE-AAA2"))
		}
	}()
	wg.Wait()
}
