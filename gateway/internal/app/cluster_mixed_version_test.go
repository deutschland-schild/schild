//go:build !release

package app_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A rolling upgrade: one gateway of a pair is upgraded while the other
// still runs the earlier release, as a process of its own built from that
// release (scripts/mixed-version-test.sh builds it and sets
// SCHILD_OLD_APP_TEST). The gateway that is upgraded holds a change it
// could not send before it stopped, and the old gateway publishes the last
// shared value of the entry again meanwhile. The change holds on both
// afterwards (contracts/cluster.md section 5).
//
// Two forms of the replay. With the fields in the order they had, a pair of
// 0.1.0-alpha.15 keeps the change too: losing it there was a regression of
// the build that came after. With the fields in another order 0.1.0-alpha.15
// loses the change itself, since it compares bytes.
//
// Without SCHILD_OLD_APP_TEST the test is skipped: `go test` has no binary
// of an earlier release.
func TestMixedVersionUpgradeKeepsAnUnsentEdit(t *testing.T) {
	old := os.Getenv("SCHILD_OLD_APP_TEST")
	if old == "" {
		t.Skip("SCHILD_OLD_APP_TEST is not set (scripts/mixed-version-test.sh)")
	}
	for _, c := range []struct{ name, replay string }{
		{"the replay has the fields in the same order", `{"z":1,"b":2}`},
		{"the replay has the fields in another order", `{"b":2,"z":1}`},
	} {
		t.Run(c.name, func(t *testing.T) { mixedUpgrade(t, old, c.replay) })
	}
}

func mixedUpgrade(t *testing.T, old, replay string) {
	const (
		key   = "mixed_v1"
		start = `{"a":{"z":1,"b":2},"c":{"y":1,"x":2}}`
		edit  = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	)
	nodes := newGroup(t, "web-1", "web-2")
	a := nodes[0]
	dir := t.TempDir()
	a.dir = filepath.Join(dir, "a")
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(old, "-test.run=^TestMixedOldGateway$", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "MIXED_DIR="+dir, "MIXED_PEERS="+strings.Join(a.peers, ","), "MIXED_SECRET="+a.secretFile,
		"MIXED_START="+start, "MIXED_EDIT="+edit, "MIXED_REPLAY="+replay)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	finish := func() error {
		if err := os.WriteFile(filepath.Join(dir, "finish"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return <-exited
	}
	// The old process ran both gateways on the earlier release, stopped
	// web-1 with the change, and published the replay on web-2.
	ready := filepath.Join(dir, "ready")
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("the gateway of the earlier release stopped before it was ready: %v\n%s", err, out.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	a.start(t)
	inService(t, a)
	deadline := time.Now().Add(15 * time.Second)
	for !sameJSON(kvOf(a, key), edit) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	upgraded := kvOf(a, key)
	if err := finish(); err != nil {
		t.Fatalf("the gateway of the earlier release failed: %v\n%s", err, out.String())
	}
	result, err := os.ReadFile(filepath.Join(dir, "result"))
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(upgraded, edit) {
		t.Errorf("the upgraded gateway lost the change it had not sent: it stores %s", upgraded)
	}
	if !sameJSON(string(result), edit) {
		t.Errorf("the gateway of the earlier release does not hold the change: it stores %s", result)
	}
	if !sameJSON(kvOf(a, key), edit) {
		t.Errorf("the change did not stay on the upgraded gateway: it stores %s", kvOf(a, key))
	}
}
