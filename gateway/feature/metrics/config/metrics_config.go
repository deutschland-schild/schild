// Package config is what an operator can set for the metrics: the JSON of the Caddy module
// schild.metrics, its default and its checks.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"net"
	"strconv"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// MetricsConfig is the listener for Prometheus and for checks of the health on this host. In
// a Caddyfile it is
//
//	schild {
//		metrics 127.0.0.1:9101
//	}
type MetricsConfig struct {
	// Listen is host:port. An address on every interface needs AnyInterfaceEnv (ADR-0007).
	Listen string `json:"listen,omitempty" caddyfile:"argument"`
}

// defaultListen is the listener without a setting. The health check of the image asks it.
const defaultListen = "127.0.0.1:9101"

// SetDefaults fills in what is not set.
func (c *MetricsConfig) SetDefaults() { config_defaults.SetIfZero(&c.Listen, defaultListen) }

// Check refuses an address nobody can listen on. Call it after SetDefaults.
func (c *MetricsConfig) Check() error {
	_, port, err := net.SplitHostPort(c.Listen)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil {
		return contract.Errf(contract.CodeConfig, "metrics.listen: %q is not host:port", c.Listen)
	}
	return nil
}
