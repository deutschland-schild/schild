// Package body_temp is the space under the data directory where request bodies lie that do
// not fit into memory.
package body_temp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/contract/bodylimit"
)

// Dir is the temp space of request bodies under the data directory.
func Dir(dataDir string) string { return filepath.Join(dataDir, bodylimit.TempDir) }

// Prepare creates the temp space of bodies, removes what an earlier
// process left there and points TMPDIR at it (contracts/storage-bounds.md
// section 8). The content is visitor data, so nothing else may keep it.
//
// TMPDIR must be set before the first WAF instance: Coraza takes the place of
// its body buffers from os.TempDir when a WAF is built and ignores SecTmpDir,
// and it asks os.TempDir again for every multipart file.
func Prepare(dataDir string) (removed int, err error) {
	dir := Dir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("body temp space: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return 0, fmt.Errorf("body temp space: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("body temp space: %w", err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !isTempFile(e.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return removed, fmt.Errorf("body temp space: %w", err)
		}
		removed++
	}
	if err := os.Setenv("TMPDIR", dir); err != nil {
		return removed, fmt.Errorf("body temp space: %w", err)
	}
	return removed, nil
}

func isTempFile(name string) bool {
	for _, p := range bodylimit.TempFilePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Bytes sums the sizes of the temp files of bodies in dir.
func Bytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range entries {
		if !isTempFile(e.Name()) {
			continue
		}
		if st, err := e.Info(); err == nil && st.Mode().IsRegular() {
			n += st.Size()
		}
	}
	return n
}
