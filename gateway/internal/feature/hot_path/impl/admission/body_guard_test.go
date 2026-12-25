package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// A read deadline is the server ending a stalled body: the client is there, and
// counts like one that left. A broken body stays an error.
func TestReadEnd(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	if e := readEnd(r, os.ErrDeadlineExceeded); e != bodylimit.ReadEndTimeout {
		t.Fatal(e)
	}
	if e := readEnd(r, fmt.Errorf("read: %w", os.ErrDeadlineExceeded)); e != bodylimit.ReadEndTimeout {
		t.Fatal(e)
	}
	if e := readEnd(r, errors.New("invalid byte in chunk length")); e != bodylimit.ReadEndError {
		t.Fatal(e)
	}
	for _, err := range []error{io.ErrUnexpectedEOF, syscall.ECONNRESET, net.ErrClosed} {
		if e := readEnd(r, err); e != bodylimit.ReadEndClientLeft {
			t.Fatalf("%v: %s", err, e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := readEnd(r.WithContext(ctx), errors.New("stream closed")); e != bodylimit.ReadEndClientLeft {
		t.Fatal(e)
	}
}

// The meter gives what bodylimit.Rate gives, on every rate vector.
func TestRateMeterVectors(t *testing.T) {
	files, err := vectors.Files("../../../../../../contracts/vectors/body-limits/valid")
	if err != nil || len(files) == 0 {
		t.Fatalf("vectors: %v (%d)", err, len(files))
	}
	n := 0
	for _, f := range files {
		v, err := vectors.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		var in struct {
			Op       string              `json:"op"`
			Arrivals []bodylimit.Arrival `json:"arrivals"`
			EndMS    int64               `json:"end_ms"`
		}
		if err := json.Unmarshal(v.InputDecoded, &in); err != nil {
			t.Fatal(err)
		}
		if in.Op != "rate" {
			continue
		}
		n++
		var windows []int64
		var firstBelow *int
		i := 0
		m := &rateMeter{sample: func(rate int64, first bool) {
			windows = append(windows, rate)
			if first {
				j := i
				firstBelow = &j
			}
			i++
		}}
		for _, a := range in.Arrivals {
			if a.TMS <= in.EndMS {
				m.add(a.TMS, a.Bytes)
			}
		}
		m.close(in.EndMS)
		want := bodylimit.Rate(in.Arrivals, in.EndMS)
		if fmt.Sprint(windows) != fmt.Sprint(want.Windows) && len(windows)+len(want.Windows) != 0 {
			t.Fatalf("%s: windows %v, want %v", f, windows, want.Windows)
		}
		if (firstBelow == nil) != (want.FirstBelow == nil) || (firstBelow != nil && *firstBelow != *want.FirstBelow) {
			t.Fatalf("%s: first below %v, want %v", f, firstBelow, want.FirstBelow)
		}
	}
	if n == 0 {
		t.Fatal("no rate vector ran")
	}
}

// A body that sends nothing shows up while it is open, and counts once. No
// sample after its end, none for the partial window.
func TestRateMeterStall(t *testing.T) {
	var rates []int64
	below := 0
	m := &rateMeter{sample: func(rate int64, first bool) {
		rates = append(rates, rate)
		if first {
			below++
		}
	}}
	m.add(100, 300<<10)
	if !m.tick(31_000) || !m.tick(61_000) || !m.tick(91_000) {
		t.Fatal("open body reported closed")
	}
	if fmt.Sprint(rates) != "[10240 0 0]" || below != 1 {
		t.Fatalf("rates %v below %d", rates, below)
	}
	m.close(100_000)
	if m.tick(200_000) {
		t.Fatal("closed body reported open")
	}
	if len(rates) != 3 {
		t.Fatalf("samples after the end: %v", rates)
	}
}
