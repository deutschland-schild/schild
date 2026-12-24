package retention

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// ADR-0011: an unreachable cap sets the hint flag and logs at most one warning
// per hour; a pass that reaches the cap clears the flag.
func TestSizeCapWarnsOncePerHour(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	ret := NewRetention(nil, nil, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	now := time.Now()
	r := &store.CapResult{CapBytes: 10 << 20, UsedAfter: 12 << 20, Unreachable: true}
	ret.noteSizeCap(r, now)
	ret.noteSizeCap(r, now.Add(30*time.Minute))
	ret.noteSizeCap(r, now.Add(59*time.Minute))
	if n := strings.Count(buf.String(), "store_cap_unreachable"); n != 1 || !ret.SizeCapUnreachable() {
		t.Fatalf("%d warnings, flag %t:\n%s", n, ret.SizeCapUnreachable(), buf.String())
	}
	ret.noteSizeCap(r, now.Add(61*time.Minute))
	if n := strings.Count(buf.String(), "store_cap_unreachable"); n != 2 {
		t.Fatalf("%d warnings after an hour", n)
	}
	ret.noteSizeCap(&store.CapResult{CapBytes: 10 << 20, UsedAfter: 9 << 20}, now.Add(62*time.Minute))
	if ret.SizeCapUnreachable() {
		t.Fatal("flag not cleared")
	}
}
