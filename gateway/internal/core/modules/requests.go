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

// ProvidesMetricsHandler is the service behind GET /metrics on listen.metrics, which the core opens.
type ProvidesMetricsHandler interface {
	MetricsHandler() http.Handler
}

// NoMetricsHandler stands for a build without one: the path is not found.
var NoMetricsHandler ProvidesMetricsHandler = noMetricsHandler{}

type noMetricsHandler struct{}

func (noMetricsHandler) MetricsHandler() http.Handler { return http.NotFoundHandler() }
