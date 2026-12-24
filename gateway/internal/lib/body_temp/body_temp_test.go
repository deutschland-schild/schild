package body_temp

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

func TestPrepareBodyTempCleans(t *testing.T) {
	t.Setenv("TMPDIR", os.Getenv("TMPDIR")) // restored after the test
	data := t.TempDir()
	dir := Dir(data)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"body123", "crzmp456", "keep.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "body-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	n, err := Prepare(data)
	if err != nil || n != 2 {
		t.Fatalf("removed %d: %v", n, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 || entries[0].Name() != "body-dir" || entries[1].Name() != "keep.txt" {
		t.Fatalf("left: %v", entries)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if os.TempDir() != dir {
		t.Fatalf("TempDir %q", os.TempDir())
	}
}

// Bodies spool under storage.path, also the second copy of multipart files,
// which Coraza places on its own: a WAF built after Prepare must use
// it. The temp files are gone when the transaction closed.
func TestBodiesSpoolToBodyTemp(t *testing.T) {
	t.Setenv("TMPDIR", os.Getenv("TMPDIR"))
	data := t.TempDir()
	if _, err := Prepare(data); err != nil {
		t.Fatal(err)
	}
	dir := Dir(data)
	inst, err := engine.Build(engine.Config{BodyLimit: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	const boundary = "b0undary"
	file := strings.Repeat("x", 300<<10)
	body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n" + file + "\r\n--" + boundary + "--\r\n"
	r := httptest.NewRequest("POST", "/upload", strings.NewReader(body))
	r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	tx, _ := inst.NewTransaction()
	request_inspection.ProcessHeaders(tx, r, "192.0.2.1", 40000)
	if _, _, err := request_inspection.ReadBodyInfo(tx, r, hard_limits.Limits{Body: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		seen[e.Name()[:4]] = true
	}
	if !seen["body"] || !seen["crzm"] {
		t.Fatalf("temp files in %s: %v", dir, entries)
	}
	if Bytes(dir) < 2*int64(len(file)) {
		t.Fatalf("spool %d", Bytes(dir))
	}
	_ = tx.Close()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left after close: %v", entries)
	}
}
