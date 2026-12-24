//go:build !release

package apptest

import (
	"strings"
	"sync"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	cluster "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

var parallelHashKey sync.Once

// Parallel is t.Parallel for the tests that run whole gateways; none of them calls
// t.Parallel itself. The package comment says which test may be parallel.
//
// The keyed hashes of the behaviour engine are one per process
// (behaviour_engine.SetHashKey), and a node of a group sets them from its group
// secret when it starts. Groups that run at the same time would break each
// other's tables. So from the first parallel test on, every node hashes
// under one key, as with group_of_gateways.OneGroupHashKey. That is safe because Go continues
// a parallel test only when every sequential test of the package ended:
// those still run with the key of their own group. It holds for a test
// function only, a subtest continues earlier.
func Parallel(t *testing.T) {
	t.Helper()
	if strings.Contains(t.Name(), "/") {
		t.Fatal("Parallel is for a test function, not for a subtest")
	}
	t.Parallel()
	parallelHashKey.Do(func() {
		key := [16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
		cluster.SetHashKey(key)
		behaviour_engine.SetHashKey(key)
	})
}
