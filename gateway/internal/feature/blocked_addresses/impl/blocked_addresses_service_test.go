package impl

import (
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A list that cannot be read is not an empty one: the block added next would
// replace all others.
func TestUnreadableBlocksAreAnError(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	if list, err := storedBlocks(t.Context(), db); err != nil || len(list) != 0 {
		t.Fatalf("nothing stored: %v %v", list, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := storedBlocks(t.Context(), db); err == nil {
		t.Error("a database that cannot be read gives an empty list")
	}
}
