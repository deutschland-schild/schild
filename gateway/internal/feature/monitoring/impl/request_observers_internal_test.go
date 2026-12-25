package impl

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

func TestServedRequest(t *testing.T) {
	at := time.UnixMilli(1_797_000_000_123)
	client := netip.MustParseAddr("203.0.113.42")
	got := servedRequest(&reqring.RequestEntry{T: at.UnixMilli(), Client: client, Site: "shop", Host: "Shop.example", RawPath: "/a", UA: "curl", EventID: "ev-1",
		Rules: [3]string{"942100", "941100"}, NRules: 2, Score: 10, Status: 403, BytesOut: 7, ASN: 64500, Country: [2]byte{'D', 'E'}, Method: 2, Outcome: reqring.OutcomeBlockedWAF})
	want := monitoring.ServedRequest{Time: at, Client: client, Site: "shop", Host: "Shop.example", RawPath: "/a", UA: "curl", EventID: "ev-1",
		Rules: []string{"942100", "941100"}, Score: 10, Status: 403, BytesOut: 7, ASN: 64500, Country: "DE", Method: "POST", Outcome: "blocked_waf"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	// Values out of range name nothing.
	if r := servedRequest(&reqring.RequestEntry{Method: 200, Outcome: 200, NRules: 200}); r.Method != "" || r.Outcome != "" || r.Country != "" || len(r.Rules) != 3 {
		t.Errorf("out of range: %+v", r)
	}
}

// Without an observer, a request costs no allocation.
func TestRequestWithoutObserverIsFree(t *testing.T) {
	o := new(requestObservers)
	o.use(nil)
	e := reqring.RequestEntry{Host: "shop.example", NRules: 1}
	if n := testing.AllocsPerRun(1000, func() { o.requestServed(e) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

// testObserver is busy with each request until finish is closed.
type testObserver struct {
	observes     bool
	busy, finish chan struct{}
	got          int
}

func (*testObserver) StartSlot() modules.StartSlot { return modules.StartSlotListeners }
func (*testObserver) StopSlot() modules.StopSlot   { return modules.StopSlotListeners }
func (*testObserver) Start()                       {}
func (*testObserver) Stop()                        {}
func (o *testObserver) ObservesRequests() bool     { return o.observes }
func (o *testObserver) OnRequestServed(monitoring.ServedRequest) {
	o.got++
	if o.busy != nil {
		close(o.busy)
		<-o.finish
	}
}

// TestReloadWaitsForARequestOnItsWay: a reload replaces an observer only when it has
// the request it is being given. The next request goes to the new one alone, and one
// that wants none gets none.
func TestReloadWaitsForARequestOnItsWay(t *testing.T) {
	old := &testObserver{observes: true, busy: make(chan struct{}), finish: make(chan struct{})}
	next, off := &testObserver{observes: true}, &testObserver{}
	o := new(requestObservers)
	o.use([]monitoring.RequestObserver{old})
	given, replaced := make(chan struct{}), make(chan struct{})
	go func() { o.requestServed(reqring.RequestEntry{}); close(given) }()
	<-old.busy
	go func() { o.use([]monitoring.RequestObserver{next, off}); close(replaced) }()
	select {
	case <-replaced:
		t.Error("the reload did not wait for the request")
	case <-time.After(50 * time.Millisecond):
	}
	close(old.finish)
	<-given
	<-replaced
	o.requestServed(reqring.RequestEntry{})
	if old.got != 1 || next.got != 1 || off.got != 0 {
		t.Errorf("old %d, new %d, off %d requests, want 1, 1, 0", old.got, next.got, off.got)
	}
}
