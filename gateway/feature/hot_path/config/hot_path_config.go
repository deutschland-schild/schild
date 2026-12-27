// Package config is what an operator can set for the way of a request: the JSON of the Caddy
// module schild.hot_path, its defaults and its checks. It imports nothing of the feature.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/size_settings"
)

// HotPathConfig are the limits every request meets, whatever the rules say of it
// (ADR-0003), and the page a visitor gets when the gateway has too much to do. In Caddy's
// JSON they are
//
//	apps.schild.modules.hot_path
//
// The limits work from the start of the gateway to its end: the requests that run are
// counted against them. The waiting page and the headers can change in a reload.
type HotPathConfig struct {
	// WaitingPage: a visitor gets a page that tries again, in place of an error (FEAT-03).
	WaitingPage *bool `json:"waiting_page"` // default true
	// ExposeServerHeaders keeps Server and Via in the answers. Without it they are removed from
	// every website, the Server of the backend included.
	ExposeServerHeaders bool `json:"expose_server_headers"`
	// RequestBodyLimit is the largest body of a request.
	RequestBodyLimit int64 `json:"request_body_limit" caddyfile:"size"`
	// RawBodyLimit is the largest body that is neither text nor a form with files: the
	// rules read it as one piece.
	RawBodyLimit int64             `json:"raw_body_limit" caddyfile:"size"`
	Body         BodyConfig        `json:"body"`
	Requests     RequestsConfig    `json:"requests"`
	Connections  ConnectionsConfig `json:"connections"`
}

// BodyConfig bounds the bodies being read, and those that wait for the backend. 0 for a
// limit of the whole gateway: it follows from the memory.
type BodyConfig struct {
	MaxPerClient    int   `json:"max_per_client"`
	MaxPerNetwork   int   `json:"max_per_network"`
	MaxInFlight     int   `json:"max_in_flight"`
	MaxInFlightSize int64 `json:"max_in_flight_size" caddyfile:"size"`
	// A body that was checked waits for the backend in memory.
	MaxWaitingSizePerClient  int64 `json:"max_waiting_size_per_client" caddyfile:"size"`
	MaxWaitingSizePerNetwork int64 `json:"max_waiting_size_per_network" caddyfile:"size"`
	MaxWaitingSize           int64 `json:"max_waiting_size" caddyfile:"size"`
	MaxLargeInFlight         int   `json:"max_large_in_flight"`
}

// RequestsConfig bounds the requests that wait for the backend. MaxWaiting 0: it follows
// from the memory.
type RequestsConfig struct {
	MaxWaitingPerClient  int `json:"max_waiting_per_client"`
	MaxWaitingPerNetwork int `json:"max_waiting_per_network"`
	MaxWaiting           int `json:"max_waiting"`
}

// ConnectionsConfig bounds the open connections. MaxOpen 0: it follows from the memory.
type ConnectionsConfig struct {
	MaxPerClient  int `json:"max_per_client"`
	MaxPerNetwork int `json:"max_per_network"`
	MaxOpen       int `json:"max_open"`
}

// defaultRequestBodyLimit is 12.5 MiB.
const defaultRequestBodyLimit = 13107200

// WaitingPageOn reports whether visitors get the waiting page.
func (c *HotPathConfig) WaitingPageOn() bool { return c.WaitingPage == nil || *c.WaitingPage }

// SetDefaults fills in what is not set.
func (c *HotPathConfig) SetDefaults() {
	if c.WaitingPage == nil {
		c.WaitingPage = new(true)
	}
	config_defaults.SetIfZero(&c.RequestBodyLimit, defaultRequestBodyLimit)
	config_defaults.SetIfZero(&c.RawBodyLimit, bodylimit.DefaultRawLimitBytes)
	config_defaults.SetIfZero(&c.Body.MaxPerClient, bodylimit.DefaultMaxPerClient)
	config_defaults.SetIfZero(&c.Body.MaxPerNetwork, bodylimit.DefaultMaxPerNetwork)
	config_defaults.SetIfZero(&c.Body.MaxInFlightSize, bodylimit.DefaultMaxInFlightBytes)
	config_defaults.SetIfZero(&c.Body.MaxWaitingSizePerClient, bodylimit.DefaultMaxWaitingBytesPerClient)
	config_defaults.SetIfZero(&c.Body.MaxWaitingSizePerNetwork, bodylimit.DefaultMaxWaitingBytesPerNetwork)
	config_defaults.SetIfZero(&c.Requests.MaxWaitingPerClient, bodylimit.DefaultMaxWaitingPerClient)
	config_defaults.SetIfZero(&c.Requests.MaxWaitingPerNetwork, bodylimit.DefaultMaxWaitingPerNetwork)
	config_defaults.SetIfZero(&c.Connections.MaxPerClient, bodylimit.DefaultMaxConnsPerClient)
	config_defaults.SetIfZero(&c.Connections.MaxPerNetwork, bodylimit.DefaultMaxConnsPerNetwork)
}

// Check refuses limits no gateway can run with. Call it after SetDefaults.
func (c *HotPathConfig) Check() error {
	for _, n := range []struct {
		key             string
		value, min, max int64
		// derived: 0 stands for a limit that follows from the memory.
		derived bool
		size    bool
	}{
		{key: "request_body_limit", value: c.RequestBodyLimit, min: size_settings.KiB, max: 128 * size_settings.MiB, size: true},
		{key: "raw_body_limit", value: c.RawBodyLimit, min: size_settings.KiB, max: 128 * size_settings.MiB, size: true},
		{key: "body.max_per_client", value: int64(c.Body.MaxPerClient), min: 1, max: 4096},
		{key: "body.max_per_network", value: int64(c.Body.MaxPerNetwork), min: 1, max: 65536},
		{key: "body.max_in_flight", value: int64(c.Body.MaxInFlight), min: 1, max: 1 << 20, derived: true},
		{key: "body.max_in_flight_size", value: c.Body.MaxInFlightSize, min: size_settings.MiB, max: size_settings.TiB, size: true},
		{key: "body.max_waiting_size_per_client", value: c.Body.MaxWaitingSizePerClient, min: size_settings.MiB, max: size_settings.TiB, size: true},
		{key: "body.max_waiting_size_per_network", value: c.Body.MaxWaitingSizePerNetwork, min: size_settings.MiB, max: size_settings.TiB, size: true},
		{key: "body.max_waiting_size", value: c.Body.MaxWaitingSize, min: size_settings.MiB, max: size_settings.TiB, derived: true, size: true},
		{key: "body.max_large_in_flight", value: int64(c.Body.MaxLargeInFlight), min: 1, max: 1 << 20, derived: true},
		{key: "requests.max_waiting_per_client", value: int64(c.Requests.MaxWaitingPerClient), min: 1, max: 1 << 20},
		{key: "requests.max_waiting_per_network", value: int64(c.Requests.MaxWaitingPerNetwork), min: 1, max: 1 << 22},
		{key: "requests.max_waiting", value: int64(c.Requests.MaxWaiting), min: 1, max: 1 << 22, derived: true},
		{key: "connections.max_per_client", value: int64(c.Connections.MaxPerClient), min: 1, max: 1 << 20},
		{key: "connections.max_per_network", value: int64(c.Connections.MaxPerNetwork), min: 1, max: 1 << 22},
		{key: "connections.max_open", value: int64(c.Connections.MaxOpen), min: 1, max: 1 << 22, derived: true},
	} {
		if n.derived && n.value == 0 {
			continue
		}
		if n.size {
			if err := size_settings.Check(n.value, n.min, n.max); err != nil {
				return contract.Errf(contract.CodeConfig, "hot_path.%s: %v", n.key, err)
			}
			continue
		}
		if n.value < n.min || n.value > n.max {
			return contract.Errf(contract.CodeConfig, "hot_path.%s: %d is not between %d and %d", n.key, n.value, n.min, n.max)
		}
	}
	return c.checkNested()
}

// checkNested: a limit of one client is within that of its network, and that within the one
// of the gateway.
func (c *HotPathConfig) checkNested() error {
	b, r, n := c.Body, c.Requests, c.Connections
	for _, problem := range []string{
		bodylimit.CheckConfig(b.MaxPerClient, b.MaxPerNetwork, b.MaxInFlight, b.MaxInFlightSize, c.RequestBodyLimit,
			b.MaxWaitingSizePerClient, b.MaxWaitingSizePerNetwork, b.MaxWaitingSize),
		bodylimit.CheckRequests(r.MaxWaitingPerClient, r.MaxWaitingPerNetwork, r.MaxWaiting),
		bodylimit.CheckConnections(n.MaxPerClient, n.MaxPerNetwork, n.MaxOpen),
	} {
		if problem != "" {
			return contract.Errf(contract.CodeConfig, "%s", problem)
		}
	}
	return nil
}

// ChangedLimits are the keys of the limits that differ in next, sorted. Call it after
// SetDefaults: a default written out is no change.
func (c *HotPathConfig) ChangedLimits(next *HotPathConfig) (keys []string) {
	now, then := map[string]string{}, map[string]string{}
	c.flatten("hot_path", now)
	next.flatten("hot_path", then)
	for _, key := range slices.Sorted(maps.Keys(now)) {
		if now[key] != then[key] {
			keys = append(keys, key)
		}
	}
	return keys
}

// flatten puts every limit into flat, by its key.
func (c *HotPathConfig) flatten(name string, flat map[string]string) {
	limits := *c
	limits.WaitingPage, limits.ExposeServerHeaders = nil, false // no limits, and a reload may change them
	raw, _ := json.Marshal(limits)                              // of numbers
	var add func(key string, value json.RawMessage)
	add = func(key string, value json.RawMessage) {
		var section map[string]json.RawMessage
		if value[0] != '{' || json.Unmarshal(value, &section) != nil {
			flat[key] = string(value)
			return
		}
		for k, v := range section {
			add(key+"."+k, v)
		}
	}
	add(name, raw)
}
