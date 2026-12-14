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
