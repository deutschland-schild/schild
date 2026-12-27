package size_settings

import (
	"testing"

	"github.com/dustin/go-humanize"
)

func TestText(t *testing.T) {
	for bytes, want := range map[int64]string{0: "0B", 1000: "1kB", 1024: "1KiB", 12_500_000: "12500kB", 64 * MiB: "64MiB", 10_000_000: "10MB", 3 * GiB: "3GiB", 1001: "1001B"} {
		if got := Text(bytes); got != want {
			t.Errorf("%d: %s, want %s", bytes, got, want)
		}
		if back, err := humanize.ParseBytes(want); err != nil || int64(back) != bytes {
			t.Errorf("%s reads as %d, %v", want, back, err)
		}
	}
}

func TestCheck(t *testing.T) {
	if err := Check(10*MiB, MiB, GiB); err != nil {
		t.Error(err)
	}
	if err := Check(5, MiB, GiB); err == nil || err.Error() != "5B is not between 1MiB and 1GiB" {
		t.Error(err)
	}
}

func TestInMiB(t *testing.T) {
	for bytes, want := range map[int64]int{0: 0, 1: 1, MiB: 1, 10_000_000: 10, 512 * MiB: 512} {
		if got := InMiB(bytes); got != want {
			t.Errorf("%d: %d, want %d", bytes, got, want)
		}
	}
}
