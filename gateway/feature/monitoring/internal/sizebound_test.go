package internal

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"testing"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/host_sampler"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/server_files"
)

func sizeSites(t *testing.T, n int) func() *modules.WebsitesOfConfig {
	t.Helper()
	var blocks []websites.Block
	for i := 0; i < n; i++ {
		blocks = append(blocks, websites.Block{Addresses: []string{fmt.Sprintf("app%d.example.org", i)}, Schild: true})
	}
	v := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
	if v.Err != nil {
		t.Fatal(v.Err)
	}
	return func() *modules.WebsitesOfConfig { return v }
}

func randWord(r *rand.Rand, n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[r.IntN(len(letters))]
	}
	return string(b)
}

// worstCaseRows fills one bucket of every ring with the worst case of the
// FEAT-11/FEAT-04 measurement (B.4.6): random 500-character paths, referrers
// and AS names, every list full, all countries, many rules, for n
// websites; it returns the stored row sizes (core + top) per ring.
func worstCaseRows(t *testing.T, n int) (r10s, r1m, r10m int64) {
	t.Helper()
	dir := t.TempDir()
	base := time.Now().UTC().Truncate(10 * time.Minute).Add(-time.Hour)
	m, err := NewMonitor(MonitorConfig{StoragePath: dir, Keep: config.KeepConfig{TenSecondsHours: 6, MinuteHours: 48, TenMinuteDays: 14},
		Sampler: host_sampler.HostSamplerConfig{Root: server_files.NewRoot(t), Linux: true, Host: true, Started: base, Version: "test"}, RunningWebsites: sizeSites(t, max(n, 1))}, base)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	rng := rand.New(rand.NewPCG(1, uint64(n)))
	hosts := make([]string, max(n, 1))
	for i := range hosts {
		hosts[i] = fmt.Sprintf("app%d.example.org", i)
	}
	if n == 0 {
		hosts = []string{"other.example.net"} // resolves to no website
	}
	for s := 1; s <= 600; s++ {
		m.flushWrites()
		if s%5 == 0 {
			m.Sample(base.Add(time.Duration(s) * time.Second))
		}
		for _, h := range hosts {
			for j := 0; j < 3; j++ {
				// Three 64-letter segments: the path template keeps them.
				p := "/" + randWord(rng, 64) + "/" + randWord(rng, 64) + "/" + randWord(rng, 64)
				r := newReq(p, chromeUA, "https://"+randWord(rng, 63)+".example/"+randWord(rng, 430))
				r.Host = h
				website := h
				if n == 0 {
					website = ""
				}
				c := string(rune('A'+rng.IntN(26))) + string(rune('A'+rng.IntN(26)))
				rules := []string{fmt.Sprint(900000 + rng.IntN(60000)), fmt.Sprint(900000 + rng.IntN(60000))}
				m.record(countedRequest{R: r, Website: website, Class: classBlockedWAF, Detection: true, Rules: rules, Status: 403, Timed: true, Total: time.Duration(rng.IntN(5000)) * time.Millisecond,
					Client: netip.AddrFrom4([4]byte{10, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))}), Country: c,
					ASN: uint32(64512 + rng.IntN(1000)), ASOrg: randWord(rng, 500), NetClass: netclass.Hosting})
			}
		}
		m.Tick(base.Add(time.Duration(s) * time.Second))
	}
	m.flushWrites()
	// A bucket: its ring row plus its part rows (owner and 16 bytes of row
	// header each).
	bucketBytes := `length(m.core) + COALESCE(length(m.top), 0) + COALESCE((SELECT SUM(length(p.z) + length(p.owner) + 16) FROM %[1]s_part p WHERE p.slot = m.slot), 0)`
	q := func(tbl string) (slot, size int64) {
		if err := m.store.db.QueryRow(fmt.Sprintf(`SELECT m.slot, `+bucketBytes+` AS n FROM %[1]s m ORDER BY n DESC LIMIT 1`, tbl)).Scan(&slot, &size); err != nil {
			t.Fatal(err)
		}
		return slot, size
	}
	_, r10s = q("ring_10s")
	_, r1m = q("ring_1m")
	_, r10m = q("ring_10m")
	if n == 32 && !raceEnabled {
		// Copy the largest bucket of each ring into every slot and check
		// the file against MetricsBoundBytes (SQLite pages, overflow and
		// indexes included). It writes about 400 MiB through SQLite in
		// one goroutine: under the race detector (pure-Go SQLite fully
		// instrumented) that alone exceeds the test timeout and proves
		// nothing about races, so the plain test run covers it.
		for _, r := range m.rings {
			tbl := tableOf(r.Resolution)
			slot, _ := q(tbl)
			step := int64(r.Step / time.Second)
			end := base.Unix() / step * step
			tx, err := m.store.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			for k := int64(1); k < r.Slots(); k++ {
				tt := end - k*step
				s := (tt / step) % r.Slots()
				if s == slot {
					continue
				}
				if _, err := tx.Exec(`INSERT OR REPLACE INTO `+tbl+` (slot, t, core, top) SELECT ?, ?, core, top FROM `+tbl+` WHERE slot = ?`, s, tt, slot); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(`DELETE FROM `+tbl+`_part WHERE slot = ?`, s); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(`INSERT INTO `+tbl+`_part (owner, kind, slot, t, z) SELECT owner, kind, ?, ?, z FROM `+tbl+`_part WHERE slot = ?`, s, tt, slot); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := m.store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(dir + "/metrics.db")
		if err != nil {
			t.Fatal(err)
		}
		bound := fullLists(m.rings).MetricsBoundBytes(32)
		if os.Getenv("SCHILD_PRINT_SIZES") != "" {
			t.Logf("every slot written with the largest bucket: file %.1f MiB, bound %.1f MiB", float64(st.Size())/(1<<20), float64(bound)/(1<<20))
		}
		if st.Size() > bound {
			t.Errorf("file %d bytes is over the bound %d", st.Size(), bound)
		}
	}
	return r10s, r1m, r10m
}

// documentedRows are the row sizes of the formula at StorageBounds.MetricsBoundBytes, in bytes.
var documentedRows = map[cm.Resolution]struct{ gateway, website int64 }{
	cm.Res10s: {6 << 10, 192},
	cm.Res1m:  {20 << 10, 384},
	cm.Res10m: {22 << 10, 5 << 10},
}

// The bound counts with the row sizes that TestMetricsSizeBound measures.
func TestMetricsBoundGoesByTheDocumentedRows(t *testing.T) {
	for _, ring := range cm.Rings(config.DefaultKeepTenSecondsHours, config.DefaultKeepMinuteHours, config.DefaultKeepTenMinuteDays) {
		row, slots := documentedRows[ring.Resolution], int64(ring.Slots())
		for _, w := range []int64{0, 1, 32} {
			want := slots*row.gateway*140/100 + w*slots*row.website*115/100
			if got := fullLists([]cm.Ring{ring}).MetricsBoundBytes(w); got != want {
				t.Errorf("%s with %d websites: %d bytes, the documented formula has %d", ring.Resolution, w, got, want)
			}
		}
	}
}

// fullLists is a monitoring with these rings and all top lists of each website.
func fullLists(rings []cm.Ring) monitoring.StorageBounds {
	return monitoring.StorageBounds{Rings: rings, WebsiteTopK: cm.SiteTopK}
}

// TestMetricsSizeBound: the stored rows of the worst case stay within the
// per-row sizes of MetricsBoundBytes for 1 and 32 websites, and every top
// list key is at most maxTopKeyBytes long.
func TestMetricsSizeBound(t *testing.T) {
	if testing.Short() {
		t.Skip("fills a bucket of every ring")
	}
	for _, n := range []int{0, 1, 32} {
		a, b, c := worstCaseRows(t, n)
		if os.Getenv("SCHILD_PRINT_SIZES") != "" {
			t.Logf("websites %d: row bytes 10 s %d, 1 min %d, 10 min %d", n, a, b, c)
		}
		w := int64(n)
		for resolution, row := range map[cm.Resolution]int64{cm.Res10s: a, cm.Res1m: b, cm.Res10m: c} {
			if max := documentedRows[resolution]; row > max.gateway+w*max.website {
				t.Errorf("websites %d: a row of %s has %d bytes, more than %d + %d for each website", n, resolution, row, max.gateway, max.website)
			}
		}
	}
	rings := cm.Rings(config.DefaultKeepTenSecondsHours, config.DefaultKeepMinuteHours, config.DefaultKeepTenMinuteDays)
	if os.Getenv("SCHILD_PRINT_SIZES") != "" {
		for _, n := range []int64{0, 1, 4, 32} {
			t.Logf("bound with %d websites: %.1f MiB", n, float64(fullLists(rings).MetricsBoundBytes(n))/(1<<20))
		}
	}
}

func TestTopKeysAreCut(t *testing.T) {
	tt := newTopTable(4)
	long := "/" + randWord(rand.New(rand.NewPCG(1, 2)), 600)
	tt.add(long, randWord(rand.New(rand.NewPCG(3, 4)), 300), 1, 0, 0, 0, 0)
	tt.add(long[:200]+"other", "", 1, 0, 0, 0, 0) // same first bytes: same key
	es := tt.top(4, false)
	if len(es) != 1 || len(es[0].Key) > maxTopKeyBytes || len(es[0].Label) > maxTopKeyBytes || es[0].Requests != 2 {
		t.Fatalf("%+v", es)
	}
	if es[0].Key[len(es[0].Key)-len(truncationMarker):] != truncationMarker {
		t.Fatalf("no marker: %q", es[0].Key)
	}
	// A multi-byte character at the cut is never split.
	k := truncKey(string(make([]byte, 124)) + "äöü")
	if len(k) > maxTopKeyBytes || k[len(k)-len(truncationMarker):] != truncationMarker {
		t.Fatalf("%q", k)
	}
	if n := testing.AllocsPerRun(100, func() { tt.add(long, "", 1, 0, 0, 0, 0) }); n != 0 {
		t.Fatalf("counting a known long key allocates %.0f times", n)
	}
}
