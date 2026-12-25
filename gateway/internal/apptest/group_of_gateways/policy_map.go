//go:build !release

package group_of_gateways

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"testing"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// NodeKeys makes n node keys and returns their seeds, lowest node id first:
// the node with the lowest id keeps the tasks of a group, so a test that
// writes a seed into a node's cluster directory before its first start
// decides which node that is.
func NodeKeys(t *testing.T, n int) [][]byte {
	t.Helper()
	type key struct {
		id   string
		seed []byte
	}
	var keys []key
	for i := 0; i < n; i++ {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		keys = append(keys, key{contract.NodeID(pub), seed})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].id < keys[j].id })
	out := make([][]byte, n)
	for i, k := range keys {
		out[i] = k.seed
	}
	return out
}

func (g *GroupNode) WriteNodeKey(t *testing.T, seed []byte) {
	t.Helper()
	if err := os.MkdirAll(g.ClusterDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.ClusterDir(), "node.key"), []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
