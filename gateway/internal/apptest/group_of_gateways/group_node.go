//go:build !release

// Package group_of_gateways starts gateways of one group in a test, and does on them what
// people and agents do. TEST ONLY.
package group_of_gateways

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/clustertest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

type GroupNode struct {
	Dir, Addr, Name string
	H               *apptest.Harness
	// secretFile and peers: cluster.secret_file and cluster.peers.
	SecretFile string
	Peers      []string
	// mode: the gateway mode of this node ("" autoblock, observe).
	Mode string
	// moreSettings: settings of modules besides those of the group.
	MoreSettings map[string]string
	// without leaves a module out of this node (apptest.Options).
	Without string
	// Caddyfile of this node (apptest.Options), "" for a node that does not know its sites.
	Caddyfile string
	// beforeLoops runs on the gateway of the next start before its loops run.
	BeforeLoops func(gw *core.Gateway)
}

func (g *GroupNode) ClusterDir() string { return clustertest.MeshDir(filepath.Join(g.Dir, "data")) }

// InGroup gives the module schild.cluster its settings.
func InGroup(clusterJSON string) map[string]string {
	return map[string]string{"cluster": clusterJSON}
}

func (g *GroupNode) ModuleSettings() map[string]string {
	settings := InGroup(g.ClusterJSON())
	maps.Copy(settings, g.MoreSettings)
	return settings
}

// clusterJSON are the settings of the node for its group.
func (g *GroupNode) ClusterJSON() string {
	peers := make([]string, len(g.Peers))
	for i, p := range g.Peers {
		peers[i] = fmt.Sprintf("%q", p)
	}
	return fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "peers": [%s]}`, g.Addr, g.SecretFile, strings.Join(peers, ", "))
}

func (g *GroupNode) Start(t *testing.T) {
	t.Helper()
	g.H = apptest.New(t, apptest.Options{Dir: g.Dir, NodeName: g.Name, ModuleSettings: g.ModuleSettings(), Without: g.Without, Caddyfile: g.Caddyfile, Mode: g.Mode, BeforeLoops: g.BeforeLoops})
	if NodeOf(g.H) == nil {
		t.Fatalf("%s: no cluster node", g.Name)
	}
}

// WriteSecret writes a new group secret into a file of its own.
func WriteSecret(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cluster.secret")
	secret, err := clustertest.NewGroupSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// NewGroup makes gateways as a deployment sets them up: the same secret
// file on every one and every address in cluster.peers. None runs yet.
func NewGroup(t *testing.T, names ...string) []*GroupNode {
	t.Helper()
	secretFile := WriteSecret(t)
	var nodes []*GroupNode
	var addrs []string
	for _, name := range names {
		g := &GroupNode{Dir: apptest.ShortDir(t), Addr: apptest.FreeAddr(t), Name: name, SecretFile: secretFile}
		nodes = append(nodes, g)
		addrs = append(addrs, g.Addr)
	}
	for _, g := range nodes {
		g.Peers = addrs
	}
	return nodes
}

func (g *GroupNode) Block(ip string, incident decisions.Incident, d time.Duration) {
	apptest.BehaviourOf(g.H.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Dashboard, NetClass: netclass.Hosting, Duration: d, Time: time.Now()}, incident)
}

func (g *GroupNode) Blocked(ip string) decisions.Incident {
	bi, ok := apptest.BehaviourOf(g.H.Gateway).Engine.ActiveBlock(netip.MustParseAddr(ip))
	if !ok {
		return decisions.Incident{}
	}
	return bi.Incident
}

// Pair: two gateways in one group, set up by their configuration.
func Pair(t *testing.T) (a, b *GroupNode) {
	t.Helper()
	nodes := NewGroup(t, "web-1", "web-2")
	a, b = nodes[0], nodes[1]
	a.Start(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return NodeOf(a.H).Addr() != "" })
	b.Start(t)
	return a, b
}
