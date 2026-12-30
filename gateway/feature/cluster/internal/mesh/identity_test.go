package mesh

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func filesIn(t *testing.T, dir string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// TestReadIdentityOnlyReads: whoever asks before the join finds the directory afterwards
// as it was, also one that is not there.
func TestReadIdentityOnlyReads(t *testing.T) {
	dir := Dir(t.TempDir())
	if _, err := ReadIdentity(dir); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("without a node: %v, want ErrNoGroup", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the directory was made: %v", err)
	}

	group, _, err := Configure(dir, "web-1", "127.0.0.1:8790", []byte("TEST ONLY a secret of the test group"), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := filesIn(t, dir)
	database, err := os.ReadFile(filepath.Join(dir, dbFile))
	if err != nil {
		t.Fatal(err)
	}
	who, err := ReadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if after := filesIn(t, dir); !slices.Equal(before, after) {
		t.Errorf("files %v, before %v", after, before)
	}
	if now, err := os.ReadFile(filepath.Join(dir, dbFile)); err != nil || !slices.Equal(database, now) {
		t.Errorf("cluster.db changed: %v", err)
	}

	// The node that runs is the same, and is read as well.
	n, err := Open(Options{Dir: dir, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if who.ID != n.ID() || who.Group != group || who.HashKey == nil {
		t.Errorf("%+v, want node %s of group %s with a hash key", who, n.ID(), group)
	}
	running, err := ReadIdentity(dir)
	if err != nil || running.ID != who.ID || running.HashKey == nil || *running.HashKey != *who.HashKey {
		t.Errorf("of a running node: %+v, %v", running, err)
	}
}

// A node with a key and an empty database entered no group.
func TestReadIdentityWithoutAGroup(t *testing.T) {
	dir := Dir(t.TempDir())
	s, err := openState(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.close()
	if who, err := ReadIdentity(dir); !errors.Is(err, ErrNoGroup) {
		t.Errorf("%+v, %v, want ErrNoGroup", who, err)
	}
}
