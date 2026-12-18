package blockrules_test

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
	"github.com/deutschland-schild/schild/gateway/internal/feature/blockrules"
)

func mustKey(t *testing.T, ip string) blockrules.Key {
	t.Helper()
	k, _ := blockrules.KeyOf(netip.MustParseAddr(ip))
	if !k.IsValid() {
		t.Fatalf("invalid key for %q", ip)
	}
	return k
}

func makeBlockRecord(t *testing.T, origin, incident, ip string, bits int, source string, since, until time.Time, node string) *contract.Record {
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
		NetClass:  "hosting",
		Node:      node,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &contract.Record{
		Class:   contract.ClassIncidentBlocks,
		ID:      incident,
		Origin:  origin,
		Expires: contract.TimeText(until),
		Data:    base64.StdEncoding.EncodeToString(payload),
	}
}

func TestKeyOfAndParseClientKey(t *testing.T) {
	t.Parallel()

	k4, b4 := blockrules.KeyOf(netip.MustParseAddr("203.0.113.10"))
	if !k4.IsValid() || b4 != 32 || k4.Addr().String() != "203.0.113.10" {
		t.Fatalf("KeyOf IPv4 = (%v, %d), want 203.0.113.10/32", k4, b4)
	}

	// IPv4-mapped IPv6 unmaps to IPv4 /32.
	km, bm := blockrules.KeyOf(netip.MustParseAddr("::ffff:203.0.113.10"))
	if km != k4 || bm != 32 {
		t.Fatalf("KeyOf IPv4-mapped = (%v, %d), want %v/32", km, bm, k4)
	}

	// IPv6 collapses to /64 prefix.
	k6, b6 := blockrules.KeyOf(netip.MustParseAddr("2001:db8:1:2::cafe"))
	if !k6.IsValid() || b6 != 64 || k6.String() != "2001:db8:1:2::/64" {
		t.Fatalf("KeyOf IPv6 = (%v, %d), want 2001:db8:1:2::/64", k6, b6)
	}

	if k, b := blockrules.KeyOf(netip.Addr{}); k.IsValid() || b != 0 {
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
		_, ok := blockrules.ParseClientKey(tc.s, tc.bits)
		if ok != tc.ok {
			t.Errorf("ParseClientKey(%q, %d) ok=%v, want %v", tc.s, tc.bits, ok, tc.ok)
		}
	}
}

func TestBlockSourceAndIsExcepted(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	key := mustKey(t, "203.0.113.20")

	if got := blockrules.BlockSource("scan"); got != "behaviour:scan" {
		t.Errorf("BlockSource(scan) = %q, want behaviour:scan", got)
	}
	if got := blockrules.BlockSource("agent:tok1"); got != "agent:tok1" {
		t.Errorf("BlockSource(agent:tok1) = %q, want agent:tok1", got)
	}
	if got := blockrules.BlockSource(blockrules.DashboardSource); got != blockrules.DashboardSource {
		t.Errorf("BlockSource(dashboard) = %q, want dashboard", got)
	}

	// Broad "behaviour" exception covers scenario, agent, and foreign dashboard,
	// but NOT this node's own manual dashboard block.
	broad := func(_ netip.Addr, src string, _ time.Time) bool { return src == "behaviour" }
	if !blockrules.IsExcepted(key, "scan", true, broad, now) {
		t.Error("expected own scenario block to be excepted by broad behaviour exception")
	}
	if !blockrules.IsExcepted(key, "agent:tok1", true, broad, now) {
		t.Error("expected own agent block to be excepted by broad behaviour exception")
	}
	if !blockrules.IsExcepted(key, blockrules.DashboardSource, false, broad, now) {
		t.Error("expected foreign dashboard block to be excepted by broad behaviour exception")
	}
	if blockrules.IsExcepted(key, blockrules.DashboardSource, true, broad, now) {
		t.Error("expected own dashboard block NOT to be excepted")
	}

	// Specific source exception matches only its source.
	onlyScan := func(_ netip.Addr, src string, _ time.Time) bool { return src == "behaviour:scan" }
	if !blockrules.IsExcepted(key, "scan", false, onlyScan, now) {
		t.Error("expected scan to match behaviour:scan exception")
	}
	if blockrules.IsExcepted(key, "brute", false, onlyScan, now) {
		t.Error("expected brute NOT to match behaviour:scan exception")
	}
	if blockrules.IsExcepted(key, "scan", false, nil, now) {
		t.Error("expected nil hasException to return false")
	}
}

func TestDecodeBlockRecordValidLiftIDAndHashedBlocks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	rec := makeBlockRecord(t, "node-a", "AAAA-AAA2", "203.0.113.30", 32, "behaviour:scan", now, now.Add(15*time.Minute), "web-1")

	b, ok := blockrules.DecodeBlockRecord(rec, "node-a")
	if !ok {
		t.Fatal("DecodeBlockRecord failed on valid record")
	}
	if !b.Self || b.Scenario != "scan" || b.Incident != "AAAA-AAA2" || b.Duration != 15*time.Minute || b.Node != "web-1" {
		t.Fatalf("unexpected decoded block: %+v", b)
	}

	bForeign, ok := blockrules.DecodeBlockRecord(rec, "node-b")
	if !ok || bForeign.Self {
		t.Fatalf("expected foreign block with Self=false, got %+v (ok=%v)", bForeign, ok)
	}

	if _, ok := blockrules.DecodeBlockRecord(nil, "node-a"); ok {
		t.Error("nil record must not decode")
	}
	wrongClass := *rec
	wrongClass.Class = contract.ClassLifts
	if _, ok := blockrules.DecodeBlockRecord(&wrongClass, "node-a"); ok {
		t.Error("wrong class must not decode")
	}

	if !blockrules.ValidLiftID("AAAA-AAA2") {
		t.Error("expected AAAA-AAA2 to be a valid lift ID")
	}
	if blockrules.ValidLiftID("no incident number") || blockrules.ValidLiftID("") {
		t.Error("expected invalid lift IDs to be rejected")
	}

	// RecordLiftExpires uses explicit expiry when present, otherwise now+LiftKeep.
	expRec := &contract.Record{Expires: contract.TimeText(now.Add(2 * time.Hour))}
	if got := blockrules.RecordLiftExpires(expRec, now); !got.Equal(now.Add(2 * time.Hour)) {
		t.Errorf("RecordLiftExpires explicit = %v, want %v", got, now.Add(2*time.Hour))
	}
	noExpRec := &contract.Record{Expires: "-"}
	if got := blockrules.RecordLiftExpires(noExpRec, now); !got.Equal(now.Add(blockrules.LiftKeep)) {
		t.Errorf("RecordLiftExpires fallback = %v, want %v", got, now.Add(blockrules.LiftKeep))
	}

	// HashedBlocks filters expired records and returns earliest live expiry.
	recExpired := makeBlockRecord(t, "node-a", "AAAA-AAA3", "203.0.113.31", 32, "dashboard", now.Add(-10*time.Minute), now, "web-1")
	recLater := makeBlockRecord(t, "node-b", "AAAA-AAA4", "203.0.113.32", 32, "dashboard", now, now.Add(30*time.Minute), "web-2")
	ids, ends := blockrules.HashedBlocks([]*contract.Record{recExpired, recLater, rec}, "node-a", now)
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"AAAA-AAA2", "AAAA-AAA4"}) {
		t.Errorf("HashedBlocks ids = %v, want [AAAA-AAA2 AAAA-AAA4]", ids)
	}
	if !ends.Equal(now.Add(15 * time.Minute)) {
		t.Errorf("HashedBlocks ends = %v, want %v", ends, now.Add(15*time.Minute))
	}
}

func TestHoldAndShouldRefuseMatrix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := blockrules.New(func() time.Time { return now })

	const selfOrigin, otherOrigin = "origin-self", "origin-other"
	const ip = "203.0.113.40"
	key := mustKey(t, ip)

	// 1. Expired record -> HoldIgnore.
	expired := makeBlockRecord(t, otherOrigin, "BBBB-AAA2", ip, 32, "dashboard", now.Add(-5*time.Minute), now, "web-2")
	if dec := s.Hold(expired, selfOrigin, blockrules.HoldOptions{}); dec.Action != blockrules.HoldIgnore {
		t.Fatalf("expired record action = %v, want HoldIgnore", dec.Action)
	}

	// 2. Normal foreign record -> HoldStored, NewForeign=true.
	fresh := makeBlockRecord(t, otherOrigin, "BBBB-AAA3", ip, 32, "dashboard", now, now.Add(15*time.Minute), "web-2")
	dec := s.Hold(fresh, selfOrigin, blockrules.HoldOptions{})
	if dec.Action != blockrules.HoldStored || !dec.NewForeign || s.HeldCount() != 1 || !s.IncidentKnown("BBBB-AAA3") {
		t.Fatalf("fresh foreign record: dec=%+v held=%d known=%v", dec, s.HeldCount(), s.IncidentKnown("BBBB-AAA3"))
	}

	// 3. Re-applying same incident -> HoldStored, NewForeign=false.
	dec = s.Hold(fresh, selfOrigin, blockrules.HoldOptions{})
	if dec.Action != blockrules.HoldStored || dec.NewForeign {
		t.Fatalf("duplicate foreign record: dec=%+v, want HoldStored with NewForeign=false", dec)
	}

	// 4. Cluster-lifted record -> HoldDropAndLift and removed from held; ShouldRefuse=true.
	isLifted := func(id string) bool { return id == "BBBB-AAA3" }
	if !s.ShouldRefuse(fresh, selfOrigin, isLifted) {
		t.Error("ShouldRefuse must return true for lifted incident")
	}
	dec = s.Hold(fresh, selfOrigin, blockrules.HoldOptions{Lifted: isLifted})
	if dec.Action != blockrules.HoldDropAndLift || s.HeldCount() != 0 {
		t.Fatalf("lifted record: dec=%+v held=%d", dec, s.HeldCount())
	}

	// 5. Foreign record with local LiftNoted -> HoldDropAndLift without calling TryLiftReleased.
	calledTry := false
	dec = s.Hold(fresh, selfOrigin, blockrules.HoldOptions{
		LiftNoted:       func(id string) bool { return id == "BBBB-AAA3" },
		TryLiftReleased: func(*blockrules.Block) bool { calledTry = true; return true },
	})
	if dec.Action != blockrules.HoldDropAndLift || calledTry {
		t.Fatalf("lift-noted foreign record: dec=%+v calledTry=%v", dec, calledTry)
	}

	// 6. Foreign record covered by prior local release:
	//    a) TryLiftReleased succeeds -> HoldDropAndLift.
	releaseTime := now.Add(5 * time.Second)
	s.NoteReleasedAt(key, releaseTime)
	now = releaseTime
	dec = s.Hold(fresh, selfOrigin, blockrules.HoldOptions{
		TryLiftReleased: func(*blockrules.Block) bool { return true },
	})
	if dec.Action != blockrules.HoldDropAndLift || s.HeldCount() != 0 {
		t.Fatalf("release-covered (lift noted): dec=%+v held=%d", dec, s.HeldCount())
	}

	//    b) TryLiftReleased fails -> block is held as fallback so operator can still release it.
	dec = s.Hold(fresh, selfOrigin, blockrules.HoldOptions{
		TryLiftReleased: func(*blockrules.Block) bool { return false },
	})
	if dec.Action != blockrules.HoldStored || !dec.NewForeign || s.HeldCount() != 1 {
		t.Fatalf("release-covered (lift failed): dec=%+v held=%d", dec, s.HeldCount())
	}

	// 7. Foreign record started in the same second as release is NOT covered -> HoldStored.
	sameSec := makeBlockRecord(t, otherOrigin, "BBBB-AAA4", ip, 32, "dashboard", releaseTime, releaseTime.Add(15*time.Minute), "web-2")
	calledTry = false
	dec = s.Hold(sameSec, selfOrigin, blockrules.HoldOptions{
		TryLiftReleased: func(*blockrules.Block) bool { calledTry = true; return true },
	})
	if dec.Action != blockrules.HoldStored || calledTry {
		t.Fatalf("same-second record after release: dec=%+v calledTry=%v", dec, calledTry)
	}

	// 8. Erased client -> HoldDropAndForget and ShouldRefuse=true.
	s.NoteErased(key, now, now.Add(time.Hour))
	if !s.ShouldRefuse(sameSec, selfOrigin, nil) {
		t.Error("ShouldRefuse must return true for erased client block within MaxClockAhead")
	}
	dec = s.Hold(sameSec, selfOrigin, blockrules.HoldOptions{})
	if dec.Action != blockrules.HoldDropAndForget || s.Held("BBBB-AAA4") != nil {
		t.Fatalf("erased record: dec=%+v held=%v", dec, s.Held("BBBB-AAA4"))
	}

	// 9. Block strictly after erasure + MaxClockAhead stands.
	afterErase := makeBlockRecord(t, otherOrigin, "BBBB-AAA5", ip, 32, "dashboard", now.Add(contract.MaxClockAhead+2*time.Second), now.Add(30*time.Minute), "web-2")
	if s.ShouldRefuse(afterErase, selfOrigin, nil) {
		t.Error("ShouldRefuse must return false for block strictly after erasure+MaxClockAhead")
	}
	dec = s.Hold(afterErase, selfOrigin, blockrules.HoldOptions{})
	if dec.Action != blockrules.HoldStored || !dec.NewForeign {
		t.Fatalf("post-erasure record: dec=%+v", dec)
	}
}

func TestSelectToStartWinnerAndTieBreak(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := blockrules.New(func() time.Time { return now })
	key := mustKey(t, "203.0.113.50")

	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "CCCC-AAA9", Scenario: "scan", Until: now.Add(20 * time.Minute)})
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "CCCC-AAA2", Scenario: "scan", Until: now.Add(20 * time.Minute)})
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "CCCC-AAA1", Scenario: "scan", Until: now.Add(10 * time.Minute)})
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "CCCC-AAA0", Scenario: "scan", Until: now.Add(-1 * time.Minute)})

	// Latest Until wins (20m), tie-broken by smallest incident ID (CCCC-AAA2 < CCCC-AAA9).
	got := s.SelectToStart(key, blockrules.StartOptions{})
	if got == nil || got.Incident != "CCCC-AAA2" {
		t.Fatalf("SelectToStart = %+v, want CCCC-AAA2", got)
	}

	// If CCCC-AAA2 is lift-noted, CCCC-AAA9 wins.
	got = s.SelectToStart(key, blockrules.StartOptions{
		LiftNoted: func(id string) bool { return id == "CCCC-AAA2" },
	})
	if got == nil || got.Incident != "CCCC-AAA9" {
		t.Fatalf("SelectToStart with liftNoted = %+v, want CCCC-AAA9", got)
	}

	// Exception skips scenario blocks, but allows own dashboard block.
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "CCCC-DASH", Scenario: blockrules.DashboardSource, Until: now.Add(5 * time.Minute), Self: true})
	got = s.SelectToStart(key, blockrules.StartOptions{
		HasException: func(_ netip.Addr, src string, _ time.Time) bool { return src == "behaviour" },
	})
	if got == nil || got.Incident != "CCCC-DASH" {
		t.Fatalf("SelectToStart under exception = %+v, want own dashboard block CCCC-DASH", got)
	}
}

func TestReleaseMemoryBoundariesAndCap(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := blockrules.New(func() time.Time { return base })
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
	// Expiry at ReleaseKeep.
	if !s.ReleasedBeforeAt(key, base.Add(-time.Second), base.Add(blockrules.ReleaseKeep-time.Nanosecond)) {
		t.Error("expected release to remain active just before ReleaseKeep")
	}
	if s.ReleasedBeforeAt(key, base.Add(-time.Second), base.Add(blockrules.ReleaseKeep)) {
		t.Error("expected release to expire at ReleaseKeep")
	}

	// Eviction at ReleasesMax: oldest entry is evicted.
	s2 := blockrules.New(nil)
	for i := 0; i < blockrules.ReleasesMax+5; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		s2.NoteReleasedAt(mustKey(t, ip), base.Add(time.Duration(i)*time.Millisecond))
	}
	if got := s2.ReleasedCount(); got != blockrules.ReleasesMax {
		t.Fatalf("ReleasedCount = %d, want %d", got, blockrules.ReleasesMax)
	}
	// Entry 0 was oldest and must have been evicted; latest entry must still exist.
	if s2.ReleasedBeforeAt(mustKey(t, "198.18.0.0"), base.Add(-time.Second), base.Add(time.Hour)) {
		t.Error("expected oldest release entry to be evicted")
	}
	lastIP := fmt.Sprintf("198.18.%d.%d", (blockrules.ReleasesMax+4)/256, (blockrules.ReleasesMax+4)%256)
	if !s2.ReleasedBeforeAt(mustKey(t, lastIP), base.Add(-time.Second), base.Add(time.Hour)) {
		t.Error("expected newest release entry to remain")
	}
}

func TestErasureClockBoundPruneAndApply(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := blockrules.New(func() time.Time { return at })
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
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "ERAS-OLD1", Since: at.Add(-time.Minute), Until: at.Add(2 * time.Hour)})
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "ERAS-NEW1", Since: at.Add(contract.MaxClockAhead + 2*time.Second), Until: at.Add(2 * time.Hour)})
	dropped := s.ApplyErasure(key)
	if len(dropped) != 1 || dropped[0].Incident != "ERAS-OLD1" {
		t.Fatalf("ApplyErasure dropped %+v, want [ERAS-OLD1]", dropped)
	}
	if s.Held("ERAS-OLD1") != nil || s.Held("ERAS-NEW1") == nil {
		t.Fatalf("after ApplyErasure: old=%v new=%v", s.Held("ERAS-OLD1"), s.Held("ERAS-NEW1"))
	}

	// PruneErased respects ErasurePruneInterval and removes expired entries.
	s.PruneErased(at.Add(30 * time.Second))
	if !s.HasErasures() {
		t.Fatal("erasure should not be pruned before expiry")
	}
	// Still within 1 minute of last prune -> skipped.
	s.PruneErased(at.Add(time.Hour))
	if s.HasErasures() {
		t.Fatal("erasure should be pruned once past both prune interval and expiry")
	}
}

func TestClientIncidentsResolveAndKnownNumbers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := blockrules.New(func() time.Time { return now })
	key := mustKey(t, "203.0.113.80")

	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "DDDD-AAA3", Until: now.Add(10 * time.Minute), Node: "web-1", Self: true})
	s.Put(&blockrules.Block{Key: key, Bits: 32, Incident: "DDDD-AAA2", Until: now.Add(10 * time.Minute), Node: "web-2", Self: false})

	got := s.ClientIncidents(key, "DDDD-AAA2")
	if !slices.Equal(got, []string{"DDDD-AAA2", "DDDD-AAA3"}) {
		t.Errorf("ClientIncidents dedup = %v, want [DDDD-AAA2 DDDD-AAA3]", got)
	}
	got = s.ClientIncidents(key, "DDDD-AAA1")
	if !slices.Equal(got, []string{"DDDD-AAA1", "DDDD-AAA2", "DDDD-AAA3"}) {
		t.Errorf("ClientIncidents merge = %v, want [DDDD-AAA1 DDDD-AAA2 DDDD-AAA3]", got)
	}

	// ResolveIncidentKey priority: engine > held > stored IP.
	otherKey := mustKey(t, "203.0.113.81")
	if k, ok := s.ResolveIncidentKey("DDDD-AAA2", otherKey, true, "203.0.113.82"); !ok || k != otherKey {
		t.Errorf("ResolveIncidentKey engine priority = (%v, %v), want %v", k, ok, otherKey)
	}
	if k, ok := s.ResolveIncidentKey("DDDD-AAA2", blockrules.Key{}, false, "203.0.113.82"); !ok || k != key {
		t.Errorf("ResolveIncidentKey held priority = (%v, %v), want %v", k, ok, key)
	}
	if k, ok := s.ResolveIncidentKey("UNKNOWN", blockrules.Key{}, false, "203.0.113.82"); !ok || k != mustKey(t, "203.0.113.82") {
		t.Errorf("ResolveIncidentKey stored fallback = (%v, %v)", k, ok)
	}
	if _, ok := s.ResolveIncidentKey("UNKNOWN", blockrules.Key{}, false, ""); ok {
		t.Error("ResolveIncidentKey with nothing known must return false")
	}

	// IncidentKnown stays true while lifted even after Remove, and clears on PruneExpired.
	s.NoteLift("DDDD-AAA2", now.Add(5*time.Minute))
	s.Remove("DDDD-AAA2")
	if !s.IncidentKnown("DDDD-AAA2") {
		t.Error("lifted incident must remain known after Remove")
	}
	s.Remove("DDDD-AAA3")
	if s.IncidentKnown("DDDD-AAA3") {
		t.Error("non-lifted incident must be forgotten after Remove")
	}
	s.PruneExpired(now.Add(5 * time.Minute))
	if s.IncidentKnown("DDDD-AAA2") {
		t.Error("expired lift must clear IncidentKnown")
	}
}

func TestReconcileRuleMatrix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 500e6, time.UTC)
	s := blockrules.New(func() time.Time { return now })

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
	s.NoteLift("RECN-LIFT", now.Add(time.Hour))
	s.Put(&blockrules.Block{Key: kExcepted, Bits: 32, Incident: "RECN-EXCP", Scenario: "scan", Until: now.Add(15 * time.Minute)})
	s.Put(&blockrules.Block{Key: kOwnDash, Bits: 32, Incident: "RECN-DASH", Scenario: blockrules.DashboardSource, Until: now.Add(15 * time.Minute), Self: true})
	s.Put(&blockrules.Block{Key: kTakenHeld, Bits: 32, Incident: "RECN-HOLD", Scenario: "scan", Until: now.Add(15 * time.Minute)})
	s.Put(&blockrules.Block{Key: kStartMe, Bits: 32, Incident: "RECN-STRT", Scenario: "scan", Until: now.Add(15 * time.Minute)})
	// Expired held block should be pruned before computing StartClients.
	s.Put(&blockrules.Block{Key: mustKey(t, "203.0.113.110"), Bits: 32, Incident: "RECN-EXPD", Scenario: "scan", Until: now.Add(-time.Second)})

	plan := s.Reconcile(blockrules.ReconcileOptions{
		NodeName:         "web-1",
		LiftsWaiting:     true,
		LiftNoted:        func(id string) bool { return id == "RECN-NOTE" },
		HasAnyExceptions: true,
		HasException: func(addr netip.Addr, src string, _ time.Time) bool {
			return (addr == kExcepted.Addr() || addr == kOwnDash.Addr()) && src == "behaviour"
		},
		Running: []blockrules.RunningBlock{
			{Key: kErased, Incident: "RECN-ERAS", Scenario: "scan", Since: now.Add(-time.Second), Until: now.Add(15 * time.Minute)},
			{Key: kLifted, Incident: "RECN-LIFT", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute)},
			{Key: kNoted, Incident: "RECN-NOTE", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute)},
			{Key: kExcepted, Incident: "RECN-EXCP", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kOwnDash, Incident: "RECN-DASH", Scenario: blockrules.DashboardSource, Since: now, Until: now.Add(15 * time.Minute), Taken: false},
			{Key: kTakenOrphan, Incident: "RECN-ORPH", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kTakenHeld, Incident: "RECN-HOLD", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute), Taken: true},
			{Key: kOwnNew, Incident: "RECN-NEW1", Scenario: "scan", Since: now, Until: now.Add(15 * time.Minute), Level: 2, Duration: 15 * time.Minute, NetClass: "hosting"},
			// Own block whose truncated Until <= now is skipped.
			{Key: mustKey(t, "203.0.113.111"), Incident: "RECN-TINY", Scenario: "scan", Since: now, Until: now.Add(200 * time.Millisecond)},
		},
	})

	if !slices.Equal(plan.ForgetKeys, []blockrules.Key{kErased}) {
		t.Errorf("ForgetKeys = %v, want [%v]", plan.ForgetKeys, kErased)
	}
	if !slices.Equal(plan.LiftIncidents, []string{"RECN-LIFT", "RECN-NOTE"}) {
		t.Errorf("LiftIncidents = %v, want [RECN-LIFT RECN-NOTE]", plan.LiftIncidents)
	}
	if !slices.Equal(plan.DropIncidents, []string{"RECN-EXCP", "RECN-ORPH"}) {
		t.Errorf("DropIncidents = %v, want [RECN-EXCP RECN-ORPH]", plan.DropIncidents)
	}
	if len(plan.Publish) != 1 || plan.Publish[0].Block.Incident != "RECN-NEW1" {
		t.Fatalf("Publish = %+v, want [RECN-NEW1]", plan.Publish)
	}
	if got := plan.Publish[0].Record.Source; got != "behaviour:scan" {
		t.Errorf("Publish record source = %q, want behaviour:scan", got)
	}
	// kStartMe and kExcepted (dropped from running, still held) are StartClients;
	// kTakenHeld and kOwnDash are running; RECN-EXPD was pruned.
	if !slices.Contains(plan.StartClients, kStartMe) || !slices.Contains(plan.StartClients, kExcepted) || len(plan.StartClients) != 2 {
		t.Errorf("StartClients = %v, want [%v %v]", plan.StartClients, kStartMe, kExcepted)
	}
	if s.Held("RECN-EXPD") != nil {
		t.Error("expired held block was not pruned")
	}

	// ObserveMode produces no StartClients.
	obsPlan := s.Reconcile(blockrules.ReconcileOptions{NodeName: "web-1", ObserveMode: true})
	if len(obsPlan.StartClients) != 0 {
		t.Errorf("ObserveMode StartClients = %v, want empty", obsPlan.StartClients)
	}
}

func TestReconcilePublishRateAndMaxCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := blockrules.New(func() time.Time { return now })

	// 1. Per-tick cap: 60 running own blocks -> 50 published, 10 waiting.
	running := make([]blockrules.RunningBlock, blockrules.BlocksPerTick+10)
	for i := range running {
		running[i] = blockrules.RunningBlock{
			Key:      mustKey(t, fmt.Sprintf("198.18.1.%d", i+1)),
			Incident: fmt.Sprintf("RATE-%04d", i+1),
			Scenario: "scan",
			Since:    now,
			Until:    now.Add(15 * time.Minute),
			Duration: 15 * time.Minute,
		}
	}
	plan := s.Reconcile(blockrules.ReconcileOptions{NodeName: "web-1", Running: running})
	if len(plan.Publish) != blockrules.BlocksPerTick || s.Waiting() != 10 {
		t.Fatalf("per-tick cap: published=%d waiting=%d, want %d / 10", len(plan.Publish), s.Waiting(), blockrules.BlocksPerTick)
	}

	// 2. MaxBlocks cap: 0 blocks allowed -> nothing published.
	s.Reset()
	s.SetMaxBlocks(0)
	plan = s.Reconcile(blockrules.ReconcileOptions{NodeName: "web-1", Running: running[:3]})
	if len(plan.Publish) != 0 || s.Waiting() != 3 {
		t.Fatalf("max=0 cap: published=%d waiting=%d, want 0 / 3", len(plan.Publish), s.Waiting())
	}

	// 3. MaxBlocks=2 with 1 held -> only 1 published.
	s.Reset()
	s.SetMaxBlocks(2)
	s.Put(&blockrules.Block{Key: mustKey(t, "198.18.2.1"), Bits: 32, Incident: "CAP0-0001", Until: now.Add(15 * time.Minute)})
	plan = s.Reconcile(blockrules.ReconcileOptions{NodeName: "web-1", Running: running[:3]})
	if len(plan.Publish) != 1 || s.Waiting() != 2 {
		t.Fatalf("max=2 with 1 held: published=%d waiting=%d, want 1 / 2", len(plan.Publish), s.Waiting())
	}
}

func TestConcurrentIncidentKnownAndErasures(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s := blockrules.New(func() time.Time { return now })
	key := mustKey(t, "203.0.113.200")
	rec := makeBlockRecord(t, "other", "RACE-AAA2", "203.0.113.200", 32, "dashboard", now, now.Add(15*time.Minute), "web-2")

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			s.NoteErased(key, now.Add(time.Duration(i)*time.Millisecond), now.Add(time.Hour))
			s.PruneErased(now.Add(2 * time.Minute))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.ShouldRefuse(rec, "self", nil)
			_ = s.ErasedBefore(key, now)
			_ = s.HasErasures()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.IncidentKnown("RACE-AAA2")
		}
	}()
	wg.Wait()
}
