//go:build !release

package test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// secretGroup is two gateways set up by configuration, with an old and a
// new group secret on disk: a node moves by a restart with the new file.
type secretGroup struct {
	a, b                 *group_of_gateways.GroupNode
	oldSecret, newSecret string
	caddyfile            string
}

func newSecretGroup(t *testing.T, caddyfile string) *secretGroup {
	t.Helper()
	// Two groups run in this process for a while, and the keyed hashes of
	// the behaviour engine are one per process.
	t.Cleanup(group_of_gateways.OneGroupHashKey())
	dir := t.TempDir()
	write := func(name string) string {
		secret, err := mesh.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sg := &secretGroup{oldSecret: write("old.secret"), newSecret: write("new.secret"), caddyfile: caddyfile,
		a: &group_of_gateways.GroupNode{Dir: t.TempDir(), Addr: apptest.FreeAddr(t), Name: "web-1"},
		b: &group_of_gateways.GroupNode{Dir: t.TempDir(), Addr: apptest.FreeAddr(t), Name: "web-2"}}
	sg.start(t, sg.a, sg.oldSecret)
	sg.start(t, sg.b, sg.oldSecret)
	return sg
}

func (sg *secretGroup) start(t *testing.T, g *group_of_gateways.GroupNode, secretFile string) {
	t.Helper()
	g.H = apptest.New(t, apptest.Options{Dir: g.Dir, Caddyfile: sg.caddyfile,
		ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q, %q]}`, g.Addr, secretFile, sg.a.Addr, sg.b.Addr))})
}

// move restarts a node with the new secret file, as a deployment does.
func (sg *secretGroup) move(t *testing.T, g *group_of_gateways.GroupNode) {
	t.Helper()
	if err := g.H.Stop(); err != nil {
		t.Fatal(err)
	}
	sg.start(t, g, sg.newSecret)
	if group_of_gateways.NodeOf(g.H) == nil {
		t.Fatalf("%s: no cluster node after the move", g.Name)
	}
}

func held(t *testing.T, g *group_of_gateways.GroupNode, class string) int {
	t.Helper()
	recs, err := group_of_gateways.NodeOf(g.H).State(class)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if !r.Deleted {
			n++
		}
	}
	return n
}

// What happened before and during the change of the secret reads the same
// after it: a release made in the old group while the other server was
// already in the new one ends the block there too, a setting changed in the
// new group is not taken back by the old value the second server brings,
// and an address erased on either side stays erased on both.
func TestNewGroupSecretKeepsLiftsSettingsAndErasures(t *testing.T) {
	sg := newSecretGroup(t, "")
	a, b := sg.a, sg.b
	ctx := context.Background()
	const lifted, kept, erasedBefore, erasedBetween = "203.0.113.190", "203.0.113.191", "203.0.113.192", "203.0.113.193"

	a.Block(lifted, decisions.IncidentOfRecord("S-LIFTED"), 15*time.Minute)
	a.Block(kept, decisions.IncidentOfRecord("S-KEPT"), 15*time.Minute)
	b.H.WaitFor("web-2 holds both blocks", func() bool {
		return b.Blocked(lifted) == decisions.IncidentOfRecord("S-LIFTED") && b.Blocked(kept) == decisions.IncidentOfRecord("S-KEPT")
	})
	first, second := "observe", "block"
	if apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") == first {
		first, second = second, first
	}
	if err := a.H.Module[behaviour.Rules]().ChangeScenarios(ctx, map[string]string{"path_probing": first}, nil, nil); err != nil {
		t.Fatal(err)
	}
	b.H.WaitFor("web-2 took the scenario mode of web-1", func() bool { return apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") == first })
	for _, ip := range []string{erasedBefore, erasedBetween} {
		b.H.Visit("GET", "/?q=<script>alert(1)</script>", ip, "", "")
	}
	b.H.Flush()
	a.H.Login()
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": erasedBefore, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-1: %d %s", code, body)
	}
	b.H.WaitFor("web-2 erased the first address", func() bool { return eventsOf(t, b, erasedBefore) == 0 })
	if eventsOf(t, b, erasedBetween) == 0 {
		t.Fatal("web-2 holds no event of the second address")
	}

	// web-2 moves. It keeps the blocks, the setting and the erasure.
	sg.move(t, b)
	if b.Blocked(lifted) != decisions.IncidentOfRecord("S-LIFTED") || b.Blocked(kept) != decisions.IncidentOfRecord("S-KEPT") {
		t.Fatalf("web-2 lost blocks over the move: %q, %q", b.Blocked(lifted), b.Blocked(kept))
	}
	if apptest.BehaviourOf(b.H.Gateway).Engine.Mode("path_probing") != first {
		t.Fatal("web-2 lost the scenario mode over the move")
	}
	if held(t, b, contract.ClassErasure) == 0 {
		t.Fatal("web-2 lost the erasure over the move")
	}
	// In between: web-2 changes the setting in the new group; web-1, still in
	// the old one, releases a block and erases an address.
	if err := b.H.Module[behaviour.Rules]().ChangeScenarios(ctx, map[string]string{"path_probing": second}, nil, nil); err != nil {
		t.Fatal(err)
	}
	a.Release(t, lifted)
	if code, body := a.H.API("POST", "/privacy/delete", map[string]any{"ip": erasedBetween, "confirm": true}); code != 200 {
		t.Fatalf("erasure on web-1: %d %s", code, body)
	}
	time.Sleep(1500 * time.Millisecond)
	if b.Blocked(lifted).IsZero() || eventsOf(t, b, erasedBetween) == 0 || apptest.BehaviourOf(a.H.Gateway).Engine.Mode("path_probing") != first {
		t.Fatal("something crossed between the old and the new group")
	}

	// web-1 follows.
	sg.move(t, a)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" ended the block that was released in the old group", func() bool { return g.Blocked(lifted).IsZero() })
		g.H.WaitFor(g.Name+" runs the setting made in the new group", func() bool { return apptest.BehaviourOf(g.H.Gateway).Engine.Mode("path_probing") == second })
		g.H.WaitFor(g.Name+" holds both erasures", func() bool { return held(t, g, contract.ClassErasure) == 2 })
	}
	b.H.WaitFor("web-2 erased the address web-1 erased in the old group", func() bool { return eventsOf(t, b, erasedBetween) == 0 })
	// And it stays that way: nobody brings the old block or the old value back.
	time.Sleep(1500 * time.Millisecond)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		if !g.Blocked(lifted).IsZero() || g.Blocked(kept) != decisions.IncidentOfRecord("S-KEPT") || apptest.BehaviourOf(g.H.Gateway).Engine.Mode("path_probing") != second || eventsOf(t, g, erasedBefore) != 0 {
			t.Errorf("%s after the change: lifted %q, kept %q, mode %s, events of the erased address %d", g.Name, g.Blocked(lifted), g.Blocked(kept),
				apptest.BehaviourOf(g.H.Gateway).Engine.Mode("path_probing"), eventsOf(t, g, erasedBefore))
		}
	}
}

// The certificates the group holds come along: after both servers moved,
// each still has the certificate with its key, the new group holds it as a
// record, and the storage is shared as before.
func TestNewGroupSecretKeepsCertificates(t *testing.T) {
	sg := newSecretGroup(t, reload_bench.GroupCaddyfile)
	a, b := sg.a, sg.b
	crt, key := certPair(t, "shop.example")
	dir := "certificates/local/shop.example/"
	a.Put(t, dir+"shop.example.key", key)
	a.Put(t, dir+"shop.example.crt", crt)
	a.Put(t, dir+"shop.example.json", []byte(`{"sans":["shop.example"]}`))
	both := func(g *group_of_gateways.GroupNode) bool {
		return g.Has(dir+"shop.example.crt", crt) && g.Has(dir+"shop.example.key", key)
	}
	b.H.WaitFor("web-2 holds the certificate with its key", func() bool { return both(b) })
	before := held(t, b, contract.ClassCertificates)
	if before == 0 {
		t.Fatal("the group holds no certificate record")
	}

	sg.move(t, b)
	if !both(b) || held(t, b, contract.ClassCertificates) != before {
		t.Fatalf("web-2 after its move: files %v, %d certificate records (before %d)", both(b), held(t, b, contract.ClassCertificates), before)
	}
	sg.move(t, a)
	for _, g := range []*group_of_gateways.GroupNode{a, b} {
		g.H.WaitFor(g.Name+" is in step with the other", func() bool { return group_of_gateways.NodeOf(g.H).Synced() })
		if !both(g) || held(t, g, contract.ClassCertificates) != before {
			t.Errorf("%s after both moved: files %v, %d certificate records (before %d)", g.Name, both(g), held(t, g, contract.ClassCertificates), before)
		}
	}
	// A renewal on web-2 reaches web-1 in the new group.
	crt2, key2 := certPair(t, "shop.example")
	b.Put(t, dir+"shop.example.key", key2)
	b.Put(t, dir+"shop.example.crt", crt2)
	a.H.WaitFor("web-1 holds the renewed certificate", func() bool { return a.Has(dir+"shop.example.crt", crt2) && a.Has(dir+"shop.example.key", key2) })
}

// A new secret file that cannot be used moves nothing and stops the start:
// the directory of the old group stays as it is, and with the old file the
// node is back in it.
func TestUnusableNewSecretLeavesTheOldGroup(t *testing.T) {
	sg := newSecretGroup(t, "")
	a, b := sg.a, sg.b
	a.Block("203.0.113.200", decisions.IncidentOfRecord("S-OLD"), 15*time.Minute)
	b.H.WaitFor("web-2 holds the block", func() bool { return b.Blocked("203.0.113.200") == decisions.IncidentOfRecord("S-OLD") })
	group := group_of_gateways.NodeOf(b.H).Group()
	dir := b.ClusterDir()
	if err := b.H.Stop(); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(t.TempDir(), "short.secret")
	if err := os.WriteFile(short, []byte("too-short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(t.TempDir(), "open.secret")
	secret, _ := mesh.NewSecret()
	if err := os.WriteFile(open, []byte(secret+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{short, open, filepath.Join(t.TempDir(), "missing")} {
		// schild does not start, and says why.
		h := apptest.New(t, apptest.Options{Dir: b.Dir, Caddyfile: sg.caddyfile, NewFails: true,
			ModuleSettings: group_of_gateways.InGroup(fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%q, %q]}`, b.Addr, file, a.Addr, b.Addr))})
		if !strings.Contains(h.NewErr.Error(), "cluster.secret_file") {
			t.Errorf("%s: the error does not name the secret file: %v", filepath.Base(file), h.NewErr)
		}
		st, err := mesh.ReadStatus(dir, nil)
		if err != nil || st.Group != group {
			t.Fatalf("%s: the node is in %v (%v), want %s", filepath.Base(file), st, err, group)
		}
		entries, _ := os.ReadDir(filepath.Dir(dir))
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), filepath.Base(dir)+".") {
				t.Fatalf("%s: a directory was set aside or left behind: %s", filepath.Base(file), e.Name())
			}
		}
	}
	sg.start(t, b, sg.oldSecret)
	if group_of_gateways.NodeOf(b.H) == nil || group_of_gateways.NodeOf(b.H).Group() != group {
		t.Fatal("with the old file the node is not back in its group")
	}
	a.Block("203.0.113.201", decisions.IncidentOfRecord("S-BACK"), 15*time.Minute)
	b.H.WaitFor("web-2 takes blocks of its group again", func() bool {
		return b.Blocked("203.0.113.201") == decisions.IncidentOfRecord("S-BACK") && b.Blocked("203.0.113.200") == decisions.IncidentOfRecord("S-OLD")
	})
}
