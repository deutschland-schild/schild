package bodylimit

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/netclass"
)

// A shared address never gets a 429, whichever limit it reaches (D29, E5).
func TestSharedNeverRateLimited(t *testing.T) {
	l := Limits{MaxPerClient: 1, MaxPerNetwork: 1, MaxInFlight: 1, MaxInFlightBytes: 1, MaxWaitingBytesPerClient: 1, MaxWaitingBytesPerNetwork: 1, MaxWaitingBytes: 1}
	for _, nc := range []netclass.Class{netclass.CGNAT, netclass.Mobile, netclass.Tor} {
		for _, s := range []State{{Client: 9}, {Network: 9}, {InFlight: 9}, {InFlightBytes: 9},
			{ClientWaitingBytes: 9}, {NetWaitingBytes: 9}, {WaitingBytes: 9}} {
			if d := Admit(l, s, nc, true, 0); d.Admitted || *d.Status != 503 || *d.FailClosed != FailClosedBusy {
				t.Errorf("%s %+v: %+v", nc, s, d)
			}
		}
	}
}

// A class only ever selects a limit: no media type gets past the whole limit.
func TestNoClassExceedsTheWholeLimit(t *testing.T) {
	for _, ct := range []string{"", "image/jpeg", "application/json", "multipart/form-data", "text/plain", "application/octet-stream"} {
		if LimitOf(Classify(ct), 1<<30, 1<<20) != 1<<20 {
			t.Errorf("%q exceeds request_body_limit_bytes", ct)
		}
	}
}
