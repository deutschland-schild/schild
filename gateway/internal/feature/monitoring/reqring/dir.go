package reqring

import (
	"os"
	"path/filepath"
)

// Dir is the directory of the ring below storage.path.
const Dir = "requests"

// UsedBytes sums the files of a ring directory (disk budget, ADR-0011).
func UsedBytes(storagePath string) int64 {
	ents, err := os.ReadDir(filepath.Join(storagePath, Dir))
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range ents {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			n += i.Size()
		}
	}
	return n
}
