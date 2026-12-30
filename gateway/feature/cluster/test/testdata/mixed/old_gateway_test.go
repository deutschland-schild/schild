//go:build !release

package app_test

// This file is no part of the package it lies in: Go does not build what is
// under testdata. scripts/mixed-version-test.sh copies it into the sources
// of an earlier release (gateway/internal/app) and builds the tests of that
// release with it. TestMixedVersionUpgradeKeepsAnUnsentEdit then runs that
// binary as a second process: a gateway of the earlier release that stays
// in the group while the other gateway is upgraded.
//
// It uses only test helpers that 0.1.0-alpha.15 has.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

func TestMixedOldGateway(t *testing.T) {
	dir := os.Getenv("MIXED_DIR")
	if dir == "" {
		t.Skip("run by TestMixedVersionUpgradeKeepsAnUnsentEdit")
	}
	peers := strings.Split(os.Getenv("MIXED_PEERS"), ",")
	node := func(i int) *groupNode {
		return &groupNode{name: []string{"web-1", "web-2"}[i], dir: filepath.Join(dir, []string{"a", "b"}[i]), addr: peers[i], secretFile: os.Getenv("MIXED_SECRET"), peers: peers}
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	a, b := node(0), node(1)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a, b)
	ctx := context.Background()
	const key, entry = "mixed_v1", `o["a"]`
	// Both gateways run the earlier release and share a value.
	if err := a.h.App.Store.Put(ctx, key, []byte(os.Getenv("MIXED_START"))); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("web-2 holds the value", func() bool { return kvOf(b, key) != "" })
	a.h.WaitFor("web-1 noted the value as in step", func() bool { return a.h.App.Cluster.Mark("entries:settings/"+key) != "" })
	// web-1 stops for its upgrade. A change is made on it that it could not
	// send any more.
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
	solo := apptest.New(t, apptest.Options{Dir: a.dir})
	if err := solo.App.Store.Put(ctx, key, []byte(os.Getenv("MIXED_EDIT"))); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	// web-2 publishes the entry again as it was, as a new record.
	if _, err := b.h.App.Cluster.Publish(contract.ClassSettings, contract.EntryID(key, entry), contract.NewValue(entry, []byte(os.Getenv("MIXED_REPLAY")), b.name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The other process starts web-1 and says when it is done; then web-2
	// says what it holds once it holds what is expected, or after 20 s.
	b.h.WaitFor("the upgraded gateway is done", func() bool {
		_, err := os.Stat(file("finish"))
		return err == nil
	})
	deadline := time.Now().Add(20 * time.Second)
	for !sameJSON(kvOf(b, key), os.Getenv("MIXED_EDIT")) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.WriteFile(file("result"), []byte(kvOf(b, key)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The rollback: web-1 ran a later build in a pair of that build and is
// started here on the earlier release, with the same directory. It holds a
// change it could not send before it stopped, and web-2, still on the later
// build, published the last shared value again meanwhile.
// TestMixedVersionRollbackKeepsAnUnsentEdit runs this.
func TestMixedOldRestart(t *testing.T) {
	dir := os.Getenv("MIXED_DIR")
	if dir == "" {
		t.Skip("run by TestMixedVersionRollbackKeepsAnUnsentEdit")
	}
	peers := strings.Split(os.Getenv("MIXED_PEERS"), ",")
	file := func(name string) string { return filepath.Join(dir, name) }
	a := &groupNode{name: "web-1", dir: filepath.Join(dir, "a"), addr: peers[0], secretFile: os.Getenv("MIXED_SECRET"), peers: peers}
	a.start(t)
	inService(t, a)
	if err := os.WriteFile(file("ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The other process waits for the change on web-2 and says when it is
	// done. A replay that this gateway took for news has replaced the
	// change here by then.
	a.h.WaitFor("the other gateway is done", func() bool {
		_, err := os.Stat(file("finish"))
		return err == nil
	})
	if err := os.WriteFile(file("result"), []byte(kvOf(a, "mixed_v1")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The rolling upgrade with a change in between: both gateways run the
// earlier release and no website has a policy of the browser check. web-1
// is upgraded and the first policy is set on it while web-2 still runs the
// earlier release. That release does not take the first policy of a group
// (the removal of the empty map of policies takes the policy with it), so
// this gateway says what web-2 runs then, and stops web-2 for its upgrade.
// TestMixedVersionFirstPolicyHoldsAfterTheLastUpgrade runs this.
func TestMixedOldPolicy(t *testing.T) {
	dir := os.Getenv("MIXED_DIR")
	if dir == "" {
		t.Skip("run by TestMixedVersionFirstPolicyHoldsAfterTheLastUpgrade")
	}
	peers := strings.Split(os.Getenv("MIXED_PEERS"), ",")
	node := func(i int) *groupNode {
		return &groupNode{name: []string{"web-1", "web-2"}[i], dir: filepath.Join(dir, []string{"a", "b"}[i]), addr: peers[i], secretFile: os.Getenv("MIXED_SECRET"), peers: peers}
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	waitFile := func(g *groupNode, name string) {
		g.h.WaitFor("the other process wrote "+name, func() bool {
			_, err := os.Stat(file(name))
			return err == nil
		})
	}
	a, b := node(0), node(1)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a, b)
	// Both hold one set of keys of the browser check before web-1 stops.
	b.h.WaitFor("both gateways share the keys of the browser check", func() bool {
		x, y := a.h.App.HumanCheck.State(), b.h.App.HumanCheck.State()
		return x != nil && y != nil && len(x.ClearanceKey) > 0 && string(x.ClearanceKey) == string(y.ClearanceKey)
	})
	website := b.h.App.Sites.View().Websites()[0].ID
	if err := a.h.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The other process started web-1 on the later build and set the policy.
	waitFile(b, "policy")
	b.h.WaitFor("web-2 holds the record of the policy", func() bool {
		v, _ := b.h.App.SharedEntryRecord("human_check_v1", `["entries","`+website+`"]`)
		return v != ""
	})
	window := "web-2 on the earlier release does not run the policy"
	if b.h.App.HumanCheckEntry(website) != nil {
		window = "web-2 on the earlier release runs the policy"
	}
	if err := os.WriteFile(file("window"), []byte(window), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.h.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("stopped"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(file("finish")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the other process did not finish")
}

// An account is deleted on the gateway that was upgraded, and changed later on web-2, which
// still runs the earlier release and knew nothing of it.
// TestMixedVersionDeletedAccountStaysDeleted runs this.
func TestMixedOldAccount(t *testing.T) {
	dir := os.Getenv("MIXED_DIR")
	if dir == "" {
		t.Skip("run by TestMixedVersionDeletedAccountStaysDeleted")
	}
	peers := strings.Split(os.Getenv("MIXED_PEERS"), ",")
	node := func(i int) *groupNode {
		return &groupNode{name: []string{"web-1", "web-2"}[i], dir: filepath.Join(dir, []string{"a", "b"}[i]), addr: peers[i], secretFile: os.Getenv("MIXED_SECRET"), peers: peers}
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	accounts := func(g *groupNode) string {
		var n string
		if err := g.h.App.Store.DB().QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b := node(0), node(1)
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	inService(t, a, b)
	if _, err := a.h.App.Store.DB().Exec(`INSERT INTO users(name, hash, role, created_ms) VALUES('admin', 'first', 'admin', 1000)`); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("web-2 has the account", func() bool { return accounts(b) == "1" })
	for _, g := range []*groupNode{a, b} {
		if err := g.h.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file("ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(file("deleted")); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.start(t)
	if _, err := b.h.App.Cluster.Publish(contract.ClassLogins, contract.EntryID("users", `["admin"]`), contract.NewValue(`["admin"]`, []byte(`["admin","second","admin",1000]`), b.name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("changed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("the upgraded gateway is done", func() bool {
		_, err := os.Stat(file("finish"))
		return err == nil
	})
	if err := os.WriteFile(file("result"), []byte(accounts(b)), 0o600); err != nil {
		t.Fatal(err)
	}
}
