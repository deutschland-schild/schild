package request_ring

import (
	"bytes"
	"log/slog"
	"os"
	"testing"
	"time"
)

// A failed createSeg still moves the watermark on by one millisecond, so the
// next try does not hit the same path again (adversarial review: the
// watermark used to advance only after a successful createSeg).
func TestOpenSegAdvancesWatermarkOnFailure(t *testing.T) {
	c := &clock{t: time.Date(2026, 10, 29, 10, 0, 1, 0, time.UTC)}
	cfg := Config{StoragePath: t.TempDir(), Now: c.now}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })

	// Make the ring's directory a file, so createSeg cannot open a segment.
	if err := os.RemoveAll(r.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}

	slot := c.now().UnixMilli() - c.now().UnixMilli()%600_000
	if s := r.openSeg(kindSeg, slot, 0); s != nil {
		t.Fatalf("openSeg on a blocked directory returned %v, want nil", s)
	}
	if r.lastSegStart != slot {
		t.Errorf("lastSegStart = %d after the failure, want %d", r.lastSegStart, slot)
	}
	if s := r.openSeg(kindSeg, slot, 0); s != nil {
		t.Fatalf("openSeg on a blocked directory returned %v, want nil", s)
	}
	if r.lastSegStart != slot+1 {
		t.Errorf("lastSegStart = %d after two failures in one slot, want %d", r.lastSegStart, slot+1)
	}

	// A pinned segment has its own watermark and its own log text.
	if s := r.openSeg(kindPin, slot, 0); s != nil {
		t.Fatalf("openSeg(kindPin) returned %v, want nil", s)
	}
	if r.lastPinStart != slot {
		t.Errorf("lastPinStart = %d after the failure, want %d", r.lastPinStart, slot)
	}
	if r.lastSegStart != slot+1 {
		t.Errorf("a pinned failure moved lastSegStart to %d, want %d", r.lastSegStart, slot+1)
	}
}

// A failed createSeg says which kind of segment it was: the pinned one has
// its own text, the regular one keeps the plain text.
func TestOpenSegLogsDistinctPinnedText(t *testing.T) {
	t.Run("regular", func(t *testing.T) {
		var buf bytes.Buffer
		r, err := New(Config{StoragePath: t.TempDir(), Log: slog.New(slog.NewTextHandler(&buf, nil))})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		if err := os.RemoveAll(r.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.dir, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := r.openSeg(kindSeg, 1_000, 0); s != nil {
			t.Fatalf("openSeg returned %v, want nil", s)
		}
		if !bytes.Contains(buf.Bytes(), []byte("request ring: cannot open a segment")) {
			t.Errorf("expected the regular text, got %q", buf.String())
		}
	})
	t.Run("pinned", func(t *testing.T) {
		var buf bytes.Buffer
		r, err := New(Config{StoragePath: t.TempDir(), Log: slog.New(slog.NewTextHandler(&buf, nil))})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		if err := os.RemoveAll(r.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.dir, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := r.openSeg(kindPin, 1_000, 0); s != nil {
			t.Fatalf("openSeg returned %v, want nil", s)
		}
		if !bytes.Contains(buf.Bytes(), []byte("request ring: cannot open a pinned segment")) {
			t.Errorf("expected the pinned text, got %q", buf.String())
		}
	})
}
