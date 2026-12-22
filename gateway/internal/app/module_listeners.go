package app

import (
	"time"

	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// eventsWritten gives a batch of the event log to the modules that take events.
func (a *App) eventsWritten(rows []*store.EventRow) {
	a.handover.RLock()
	defer a.handover.RUnlock()
	for _, m := range a.modules.Load().takeEvents {
		m.OnEventsStored(rows)
	}
}

// requestServed gives a request of the ring to the modules that take requests.
// It runs while the request is served: without such a module it takes no lock
// and allocates nothing.
func (a *App) requestServed(e reqring.Entry) {
	if len(a.modules.Load().takeRequests) == 0 {
		return
	}
	r := servedRequest(&e)
	a.handover.RLock()
	defer a.handover.RUnlock()
	for _, m := range a.modules.Load().takeRequests {
		m.OnRequestServed(r)
	}
}

func servedRequest(e *reqring.Entry) modules.ServedRequest {
	r := modules.ServedRequest{Time: time.UnixMilli(e.T), Client: e.Client, Site: e.Site, Host: e.Host, RawPath: e.RawPath, UA: e.UA,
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
