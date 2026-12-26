package modules

import "net/http"

// TakesRequests is the service that takes the requests of the websites. The core hands them
// from one config to the next, and says to a balancer whether this gateway is ready.
type TakesRequests interface {
	// TakeOver is called when the config of this service comes into force, after every
	// service got its settings. The requests that come from then on meet the modules of
	// this config. One that is on its way keeps those it began with.
	TakeOver()
	// Ready: requests can be inspected, or the operator wants no inspection, and in a group
	// this gateway is in service.
	Ready() bool
}

// NobodyTakesRequests stands for a build without such a service. It is never ready.
var NobodyTakesRequests TakesRequests = nobodyTakesRequests{}

type nobodyTakesRequests struct{}

func (nobodyTakesRequests) TakeOver()   {}
func (nobodyTakesRequests) Ready() bool { return false }

// HealthHandler answers whether this gateway is ready, for a balancer or another check: GET
// /readyz and GET /health say 200 when it takes requests and 503 when not, GET /healthz that
// the process lives. It never has anything else. of is asked at each call.
func HealthHandler(of func() TakesRequests) http.Handler {
	ready := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !of().Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", ready)
	mux.HandleFunc("GET /health", ready)
	return mux
}

var _ TakesRequests = nobodyTakesRequests{}
