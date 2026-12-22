package app

import (
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/gate"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

func TestServedRequest(t *testing.T) {
	at := time.UnixMilli(1_797_000_000_123)
	client := netip.MustParseAddr("203.0.113.42")
	got := servedRequest(&reqring.Entry{T: at.UnixMilli(), Client: client, Site: "shop", Host: "Shop.example", RawPath: "/a", UA: "curl", EventID: "ev-1",
		Rules: [3]string{"942100", "941100"}, NRules: 2, Score: 10, Status: 403, BytesOut: 7, ASN: 64500, Country: [2]byte{'D', 'E'}, Method: 2, Outcome: reqring.OutBlockedWAF})
	want := modules.ServedRequest{Time: at, Client: client, Site: "shop", Host: "Shop.example", RawPath: "/a", UA: "curl", EventID: "ev-1",
		Rules: []string{"942100", "941100"}, Score: 10, Status: 403, BytesOut: 7, ASN: 64500, Country: "DE", Method: "POST", Outcome: "blocked_waf"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	// Values out of range name nothing.
	if r := servedRequest(&reqring.Entry{Method: 200, Outcome: 200, NRules: 200}); r.Method != "" || r.Outcome != "" || r.Country != "" || len(r.Rules) != 3 {
		t.Errorf("out of range: %+v", r)
	}
}

// Without a module that takes requests, one costs no allocation.
func TestRequestWithoutListenerIsFree(t *testing.T) {
	a := new(App)
	a.modules.Store(new(moduleSet))
	e := reqring.Entry{Host: "shop.example", NRules: 1}
	if n := testing.AllocsPerRun(1000, func() { a.requestServed(e) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

// slowListener is a module that is busy with a batch until finish is closed.
type slowListener struct {
	busy, finish chan struct{}
	stopped      atomic.Bool
}

func (*slowListener) Start()  {}
func (l *slowListener) Stop() { l.stopped.Store(true) }
func (l *slowListener) OnEventsStored([]*store.EventRow) {
	close(l.busy)
	<-l.finish
}

// TestReloadWaitsForABatchOnItsWay: a module that takes events is stopped when
// it has the batch it is being given, so the batch is not lost.
func TestReloadWaitsForABatchOnItsWay(t *testing.T) {
	old := &slowListener{busy: make(chan struct{}), finish: make(chan struct{})}
	a := &App{Gate: new(gate.Gate)}
	a.modules.Store(&moduleSet{running: []modules.SchildService{old}, takeEvents: []modules.EventLogObserver{old}})
	given, replaced := make(chan struct{}), make(chan struct{})
	go func() { a.eventsWritten(nil); close(given) }()
	<-old.busy
	go func() { a.replaceModules(t.Context(), new(moduleSet)); close(replaced) }()
	select {
	case <-replaced:
		t.Error("the reload did not wait for the batch")
	case <-time.After(50 * time.Millisecond):
	}
	if old.stopped.Load() {
		t.Error("the old module is stopped while it takes a batch")
	}
	close(old.finish)
	<-given
	<-replaced
	if !a.waitLoops(5*time.Second) || !old.stopped.Load() {
		t.Error("the old module still runs")
	}
}

// slowSender is a module that sends what it has in Stop, until finish is closed.
type slowSender struct {
	finish chan struct{}
}

func (*slowSender) Start()                           {}
func (s *slowSender) Stop()                          { <-s.finish }
func (*slowSender) OnEventsStored([]*store.EventRow) {}

// TestReloadDoesNotWaitForASlowSender: a target that does not answer holds up no
// reload. The end of the gateway waits for what is still being sent.
func TestReloadDoesNotWaitForASlowSender(t *testing.T) {
	old := &slowSender{finish: make(chan struct{})}
	a := &App{Gate: new(gate.Gate)}
	a.modules.Store(&moduleSet{running: []modules.SchildService{old}, takeEvents: []modules.EventLogObserver{old}})
	replaced := make(chan struct{})
	go func() { a.replaceModules(t.Context(), new(moduleSet)); close(replaced) }()
	select {
	case <-replaced:
	case <-time.After(5 * time.Second):
		t.Error("the reload waits for the old module")
	}
	if a.waitLoops(50 * time.Millisecond) {
		t.Error("the gateway would end while the old module still sends")
	}
	close(old.finish)
	if !a.waitLoops(5 * time.Second) {
		t.Error("the old module does not end")
	}
}
