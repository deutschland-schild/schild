package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/bodylimit"
)

func withDefaults(change func(*HotPathConfig)) *HotPathConfig {
	c := new(HotPathConfig)
	if change != nil {
		change(c)
	}
	c.SetDefaults()
	return c
}

func TestDefaultsFit(t *testing.T) {
	t.Parallel()
	c := withDefaults(nil)
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if !c.WaitingPageOn() || c.RequestBodyLimitBytes != 13107200 || c.RawBodyLimitBytes != bodylimit.DefaultRawLimitBytes || c.Body.MaxInFlightBytes != 4<<30 {
		t.Errorf("defaults: %+v", c)
	}
	// These follow from the memory, which the config does not know.
	if c.Body.MaxInFlight != 0 || c.Body.MaxWaitingBytes != 0 || c.Body.MaxLargeInFlight != 0 || c.Requests.MaxWaiting != 0 || c.Connections.MaxOpen != 0 {
		t.Errorf("a limit of the gateway has a fixed default: %+v", c)
	}
}

func TestLimitsThatAreRefused(t *testing.T) {
	t.Parallel()
	for key, change := range map[string]func(*HotPathConfig){
		"hot_path.request_body_limit_bytes":                 func(c *HotPathConfig) { c.RequestBodyLimitBytes = 1023 },
		"hot_path.raw_body_limit_bytes":                     func(c *HotPathConfig) { c.RawBodyLimitBytes = 128<<20 + 1 },
		"hot_path.body.max_per_client: -1":                  func(c *HotPathConfig) { c.Body.MaxPerClient = -1 },
		"hot_path.body.max_per_client above":                func(c *HotPathConfig) { c.Body.MaxPerClient = 33 },
		"hot_path.body.max_per_network above":               func(c *HotPathConfig) { c.Body.MaxInFlight = 31 },
		"hot_path.body.max_in_flight_bytes below":           func(c *HotPathConfig) { c.Body.MaxInFlightBytes = 1 << 20 },
		"hot_path.body.max_waiting_bytes_per_client above":  func(c *HotPathConfig) { c.Body.MaxWaitingBytesPerClient = 1 << 30 },
		"hot_path.body.max_waiting_bytes_per_network above": func(c *HotPathConfig) { c.Body.MaxWaitingBytes = 1 << 20 },
		"hot_path.requests.max_waiting_per_client above":    func(c *HotPathConfig) { c.Requests.MaxWaitingPerClient = 5000 },
		"hot_path.requests.max_waiting_per_network above":   func(c *HotPathConfig) { c.Requests.MaxWaiting = 4000 },
		"hot_path.connections.max_per_client above":         func(c *HotPathConfig) { c.Connections.MaxPerClient = 9000 },
		"hot_path.connections.max_per_network above":        func(c *HotPathConfig) { c.Connections.MaxOpen = 8000 },
	} {
		err := withDefaults(change).Check()
		if contract.CodeOf(err) != contract.CodeConfig || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

func TestChangedLimits(t *testing.T) {
	t.Parallel()
	running := withDefaults(nil)
	if got := running.ChangedLimits(withDefaults(func(c *HotPathConfig) {
		c.WaitingPage, c.ExposeServerHeaders, c.Body.MaxPerClient = new(false), true, 8
	})); got != nil {
		t.Errorf("the waiting page, the headers and a default written out: %v", got)
	}
	next := withDefaults(func(c *HotPathConfig) { c.RawBodyLimitBytes, c.Connections.MaxOpen = 65536, 10000 })
	if got := running.ChangedLimits(next); !slices.Equal(got, []string{"hot_path.connections.max_open", "hot_path.raw_body_limit_bytes"}) {
		t.Errorf("%v", got)
	}
}
