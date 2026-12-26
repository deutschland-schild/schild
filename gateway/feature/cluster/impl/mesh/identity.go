package mesh

import (
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// Identity is who a node is in its group.
type Identity struct {
	ID    string // of the node
	Group string
	// HashKey keys the hashes the nodes compare: of user names, and of the sketches they
	// merge. Every node derives it from the group secret (state.enter). nil: this node
	// has none.
	HashKey *[16]byte
}

// metaHashKey is where a node keeps Identity.HashKey (16 bytes).
const metaHashKey = "hash_key"

// ReadIdentity reads who the node of the directory dir is (Dir). It creates and changes
// nothing there, and a node may run on the directory. ErrNoGroup: there is no node, or it
// belongs to no group.
func ReadIdentity(dir string) (Identity, error) {
	key, err := loadKey(filepath.Join(dir, keyFile), false)
	if err != nil {
		return Identity{}, err
	}
	path := filepath.Join(dir, dbFile)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return Identity{}, ErrNoGroup
	}
	mode := "mode=ro"
	if _, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) {
		// Nobody has it open. Without this SQLite would leave a -wal and a -shm file.
		mode += "&immutable=1"
	}
	db, err := sql.Open("sqlite", "file:"+path+"?"+mode+"&_pragma=busy_timeout(10000)")
	if err != nil {
		return Identity{}, err
	}
	defer db.Close()
	s := state{db: db}
	group, err := s.meta("group")
	if errors.Is(err, sql.ErrNoRows) || err == nil && len(group) == 0 {
		return Identity{}, ErrNoGroup
	}
	if err != nil {
		return Identity{}, fmt.Errorf("cluster: %s: %w", path, err)
	}
	who := Identity{ID: contract.NodeID(key.Public().(ed25519.PublicKey)), Group: string(group)}
	switch raw, err := s.meta(metaHashKey); {
	case errors.Is(err, sql.ErrNoRows) || err == nil && len(raw) != len(who.HashKey):
	case err != nil:
		return Identity{}, fmt.Errorf("cluster: %s: %w", path, err)
	default:
		who.HashKey = (*[16]byte)(raw)
	}
	return who, nil
}
