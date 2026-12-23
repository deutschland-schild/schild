package impl

import (
	"sync"
	"sync/atomic"
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// requestObservers hands each served request to the RequestObservers of the config
// that runs.
type requestObservers struct {
	// handover is held for reading while the observers get a request, and for
	// writing while a reload replaces them: so an observer gets nothing after its
	// Stop, and no request is lost in between.
	handover sync.RWMutex
	current  atomic.Pointer[[]monitoring.RequestObserver]
}

// use puts the observers of a config in place of those of the config before.
func (o *requestObservers) use(c modules.SchildCore) {
	var observers []monitoring.RequestObserver
	for _, observer := range modules.All[monitoring.RequestObserver](c.Services()) {
		if observer.ObservesRequests() {
			observers = append(observers, observer)
		}
	}
	o.handover.Lock()
	o.current.Store(&observers)
	o.handover.Unlock()
}

// requestServed runs while the request is served: without an observer it takes no
// lock and allocates nothing.
func (o *requestObservers) requestServed(e reqring.RequestEntry) {
	if observers := o.current.Load(); observers == nil || len(*observers) == 0 {
		return
	}
	r := servedRequest(&e)
	o.handover.RLock()
	defer o.handover.RUnlock()
	for _, observer := range *o.current.Load() {
		observer.OnRequestServed(r)
	}
}

func servedRequest(e *reqring.RequestEntry) monitoring.ServedRequest {
	r := monitoring.ServedRequest{Time: time.UnixMilli(e.T), Client: e.Client, Site: e.Site, Host: e.Host, RawPath: e.RawPath, UA: e.UA,
		Status: int(e.Status), Score: int(e.Score), EventID: e.EventID, ASN: e.ASN, BytesOut: e.BytesOut,
		Rules: append([]string(nil), e.Rules[:min(int(e.NRules), len(e.Rules))]...)}
	if int(e.Method) < len(reqring.Methods) {
		r.Method = reqring.Methods[e.Method]
	}
	if int(e.Outcome) < len(cr.Outcomes) {
		r.Outcome = cr.Outcomes[e.Outcome]
	}
	if e.Country[0] != 0 && e.Country[1] != 0 {
		r.Country = string(e.Country[:])
	}
	return r
}
