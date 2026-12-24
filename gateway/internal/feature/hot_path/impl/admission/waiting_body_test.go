package admission

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/waitpage"
)

func spoolFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, prefix := range bodylimit.TempFilePrefixes {
		m, err := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), prefix+"*"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m...)
	}
	return out
}

func TestWaitingBodyBothWays(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	limit := int(bodylimit.WaitingMemoryBodyBytes)
	for _, size := range []int{0, 1, limit, limit + 1, 3 * limit} {
		src := strings.Repeat("z", size)
		wb, err := NewWaitingBody(strings.NewReader(src), int64(size))
		if err != nil {
			t.Fatal(err)
		}
		if (wb.file == nil) != bodylimit.WaitsInMemory(int64(size)) {
			t.Fatalf("size %d: file %v", size, wb.file)
		}
		got, err := io.ReadAll(wb)
		if err != nil || string(got) != src {
			t.Fatalf("size %d: %d bytes, %v", size, len(got), err)
		}
		wb.Remove()
	}
	if f := spoolFiles(t); len(f) != 0 {
		t.Fatalf("temp files left: %v", f)
	}
	if _, err := NewWaitingBody(strings.NewReader("short"), 6); err == nil {
		t.Fatal("a short body in memory passed")
	}
	if _, err := NewWaitingBody(strings.NewReader("short"), int64(limit)+1); err == nil {
		t.Fatal("a short body on disk passed")
	}
	if f := spoolFiles(t); len(f) != 0 {
		t.Fatalf("temp file of a failed copy left: %v", f)
	}
}

// The transport may read after the handler returned: a removed body ends, it
// does not fail, and the end of a request can never panic a late reader.
func TestRemovedBodyEnds(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	wb, err := NewWaitingBody(strings.NewReader(strings.Repeat("z", 1<<20)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	wb.Remove()
	if n, err := wb.Read(make([]byte, 16)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("%d %v", n, err)
	}
	wb.Remove() // twice is harmless
}

// Waiting bytes of an address without a client key still count for the gateway.
func TestWaitWithoutClient(t *testing.T) {
	var l Admission
	w := l.WaitWithBody(netip.Addr{}, 10, nil)
	if l.waiting != bodylimit.Waiting(10) || len(l.waitClients) != 0 {
		t.Fatalf("%d %v", l.waiting, l.waitClients)
	}
	w.End()
	w.End()
	if l.waiting != 0 {
		t.Fatalf("after end: %d", l.waiting)
	}
}

// The errors of a shared address keep their answer in the waiting page path.
func TestWaitShareOnSharedAddressIsBusy(t *testing.T) {
	if hard_limits.ErrBodyWaitShareBusy.Status != http.StatusServiceUnavailable || hard_limits.ErrBodyWaitShare.Status != http.StatusTooManyRequests {
		t.Fatal("status")
	}
	if waitpage.ReasonOf(hard_limits.ErrBodyWaitShareBusy, false) == "" {
		t.Fatal("no waiting page for a shared address")
	}
}
