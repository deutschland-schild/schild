//go:build !release

package test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/cluster"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/humanchecktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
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

// oldProcess is the test binary of the earlier release, running one test
// of testdata/mixed as a process of its own. The two processes tell each
// other where they are by files in dir.
type oldProcess struct {
	t      *testing.T
	dir    string
	out    strings.Builder
	exited chan error
}

func startOld(t *testing.T, old, test, dir string, a *group_of_gateways.GroupNode, env ...string) *oldProcess {
	t.Helper()
	p := &oldProcess{t: t, dir: dir, exited: make(chan error, 1)}
	cmd := exec.Command(old, "-test.run=^"+test+"$", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(append(os.Environ(), "MIXED_DIR="+dir, "MIXED_PEERS="+strings.Join(a.Peers, ","), "MIXED_SECRET="+a.SecretFile), env...)
	cmd.Stdout, cmd.Stderr = &p.out, &p.out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.exited <- cmd.Wait() }()
	t.Cleanup(func() {
		// A test that failed on the way leaves the process: it ends here.
		_ = os.WriteFile(filepath.Join(dir, "finish"), nil, 0o600)
		_ = cmd.Process.Kill()
	})
	return p
}

// wait waits until the old process wrote a file.
func (p *oldProcess) wait(name string) {
	p.t.Helper()
	for {
		if _, err := os.Stat(filepath.Join(p.dir, name)); err == nil {
			return
		}
		select {
		case err := <-p.exited:
			p.t.Fatalf("the gateway of the earlier release stopped before it wrote %s: %v\n%s", name, err, p.out.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// tell writes a file the old process waits for.
func (p *oldProcess) tell(name string) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, name), nil, 0o600); err != nil {
		p.t.Fatal(err)
	}
}

// finish tells the old process to end and fails when its test failed.
func (p *oldProcess) finish() {
	p.t.Helper()
	p.tell("finish")
	if err := <-p.exited; err != nil {
		p.t.Fatalf("the gateway of the earlier release failed: %v\n%s", err, p.out.String())
	}
}

func (p *oldProcess) read(name string) string {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(b)
}

// mixedDirs gives the gateways of a pair the directories both processes
// know: <dir>/a and <dir>/b.
func mixedDirs(t *testing.T, nodes []*group_of_gateways.GroupNode) string {
	t.Helper()
	dir := t.TempDir()
	for i, d := range []string{"a", "b"} {
		nodes[i].Dir = filepath.Join(dir, d)
		if err := os.Mkdir(nodes[i].Dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mixedUpgrade(t *testing.T, old, replay string) {
	const (
		key   = "mixed_v1"
		start = `{"a":{"z":1,"b":2},"c":{"y":1,"x":2}}`
		edit  = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	)
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a := nodes[0]
	dir := mixedDirs(t, nodes)
	// The old process runs both gateways on the earlier release, stops
	// web-1 with the change, and publishes the replay on web-2.
	p := startOld(t, old, "TestMixedOldGateway", dir, a, "MIXED_START="+start, "MIXED_EDIT="+edit, "MIXED_REPLAY="+replay)
	p.wait("ready")
	a.Start(t)
	group_of_gateways.InService(t, a)
	deadline := time.Now().Add(15 * time.Second)
	for !apptest.SameJSON(kvOf(a, key), edit) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	upgraded := kvOf(a, key)
	p.finish()
	result := p.read("result")
	if !apptest.SameJSON(upgraded, edit) {
		t.Errorf("the upgraded gateway lost the change it had not sent: it stores %s", upgraded)
	}
	if !apptest.SameJSON(result, edit) {
		t.Errorf("the gateway of the earlier release does not hold the change: it stores %s", result)
	}
	if !apptest.SameJSON(kvOf(a, key), edit) {
		t.Errorf("the change did not stay on the upgraded gateway: it stores %s", kvOf(a, key))
	}
}

// A rollback: both gateways of a pair run this build. One is stopped with a
// change it could not send, and is started again on the earlier release,
// with the same directory. The other gateway published the last shared
// value of the entry again meanwhile. The change holds on both afterwards.
//
// The earlier release reads its own marks only: per entry the hash of the
// bytes the gateway held. This build keeps such marks next to its own
// (marksOf). With marks of this build alone the earlier release took the
// replay for news and lost the change.
//
// The replay has the fields in the order they had. With another order the
// earlier release loses the change in a pair of its own too, since it
// compares bytes; a rollback cannot do better than that release does.
func TestMixedVersionRollbackKeepsAnUnsentEdit(t *testing.T) {
	old := os.Getenv("SCHILD_OLD_APP_TEST")
	if old == "" {
		t.Skip("SCHILD_OLD_APP_TEST is not set (scripts/mixed-version-test.sh)")
	}
	const (
		key, entry = "mixed_v1", `o["a"]`
		start      = `{"a":{"z":1,"b":2},"c":{"y":1,"x":2}}`
		edit       = `{"a":{"z":3,"b":2},"c":{"y":1,"x":2}}`
	)
	ctx := context.Background()
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	dir := mixedDirs(t, nodes)
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, key, []byte(start)); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 holds the value", func() bool { return kvOf(b, key) != "" })
	a.H.WaitFor("web-1 noted the value as in step", func() bool { return len(group_of_gateways.StateOf(a.H).MarksForEarlierRelease(key)) == 2 })
	if err := a.H.Stop(); err != nil {
		t.Fatal(err)
	}
	solo := apptest.New(t, apptest.Options{Dir: a.Dir})
	if err := apptest.DatabaseOf(solo.Gateway).Put(ctx, key, []byte(edit)); err != nil {
		t.Fatal(err)
	}
	if err := solo.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := group_of_gateways.NodeOf(b.H).Publish(contract.ClassSettings, contract.EntryID(key, entry), contract.NewValue(entry, []byte(`{"z":1,"b":2}`), b.Name), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// web-1 comes back on the earlier release.
	p := startOld(t, old, "TestMixedOldRestart", dir, a)
	p.wait("ready")
	deadline := time.Now().Add(15 * time.Second)
	for !apptest.SameJSON(kvOf(b, key), edit) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	p.finish()
	if result := p.read("result"); !apptest.SameJSON(result, edit) {
		t.Errorf("the gateway set back to the earlier release lost the change it had not sent: it stores %s", result)
	}
	if !apptest.SameJSON(kvOf(b, key), edit) {
		t.Errorf("the gateway of this build does not hold the change: it stores %s", kvOf(b, key))
	}
}

// A rolling upgrade with a change in between. The earlier release does not
// take the first website policy of a group, and a later build on the other
// gateway cannot change that. So the supported way is: no changes while the
// gateways run different versions, and a look at the policies after the
// last restart (docs/gateway/03-cluster.md, the upgrade from
// 0.1.0-alpha.15). This test makes the change all the same, on the gateway
// that was upgraded first, and says what holds at the end: once the second
// gateway runs this build too, both run the policy. What the second gateway
// ran in between is logged and not judged.
func TestMixedVersionFirstPolicyHoldsAfterTheLastUpgrade(t *testing.T) {
	old := os.Getenv("SCHILD_OLD_APP_TEST")
	if old == "" {
		t.Skip("SCHILD_OLD_APP_TEST is not set (scripts/mixed-version-test.sh)")
	}
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	dir := mixedDirs(t, nodes)
	// The old process runs both gateways on the earlier release and stops
	// web-1 for its upgrade.
	p := startOld(t, old, "TestMixedOldPolicy", dir, a)
	p.wait("ready")
	a.Start(t)
	group_of_gateways.InService(t, a)
	website := a.H.Gateway.Websites().Websites[0].ID
	if _, err := apptest.HumanCheckOf(t, a.H.Gateway).SetPolicy(context.Background(), website, hc.Policy{Mode: hc.ModeAlways}, author.Dashboard, "admin"); err != nil {
		t.Fatal(err)
	}
	p.tell("policy")
	// The old process says what web-2 runs now, and stops it.
	p.wait("stopped")
	t.Log("while the versions differed: " + p.read("window"))
	b.Start(t)
	group_of_gateways.InService(t, a, b)
	onBoth(t, nodes, humanchecktest.HumanCheckStoreKey, "after the last upgrade the gateways do not both run the policy", func(g *group_of_gateways.GroupNode) bool {
		e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website)
		return e != nil && e.Policy.Mode == hc.ModeAlways
	})
	sameStored(t, nodes, humanchecktest.HumanCheckStoreKey, "after the last upgrade")
	staysOnBoth(t, nodes, humanchecktest.HumanCheckStoreKey, "both gateways ran the policy after the last upgrade", func(g *group_of_gateways.GroupNode) bool {
		e := apptest.HumanCheckOf(t, g.H.Gateway).Lookup(website)
		return e != nil && e.Policy.Mode == hc.ModeAlways
	})
	p.finish()
}
