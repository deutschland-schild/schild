package impl

import (
	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
)

// newConnectionLimits builds the limit of open connections (ADR-0003). The resolver decides
// who is a proxy, so a list that is too broad counts every peer as a client (G5).
func (s *HotPathState) newConnectionLimits(c modules.SchildCore, requests bodylimit.RequestLimits) *connlimit.Limiter {
	cfg := c.Config()
	lim := bodylimit.ConnLimits{MaxPerClient: cfg.WAF.Connections.MaxPerClient, MaxPerNetwork: cfg.WAF.Connections.MaxPerNetwork,
		Max: bodylimit.ConnLimit(cfg.WAF.Connections.MaxOpen, bodyMemory(s.memory))}
	c.Log.Info("open connection limits", "per_client", lim.MaxPerClient, "per_network", lim.MaxPerNetwork, "gateway", lim.Max)
	// Over HTTP/1.1 a running request holds a connection, so this limit would
	// answer first, and with a closed connection instead of a page.
	if lim.MaxPerClient < requests.MaxPerClient || lim.MaxPerNetwork < requests.MaxPerNetwork || lim.Max < requests.Max {
		c.Log.Warn("waf.connections is below waf.requests: clients on HTTP/1.1 meet the connection limit first and get a closed connection, not a page")
	}
	return connlimit.New(connlimit.Options{Limits: lim, Trusted: c.ForHotPath.Resolver.Trusted, Log: c.Log,
		NetClass: s.netClass,
		Open:     func(change float64) { s.metrics.ConnectionsOpen.Add(change) },
		Refused:  func(scope string) { s.metrics.ConnsRefused.WithLabelValues(scope).Inc() },
		Evicted:  func(scope string) { s.metrics.ConnsEvicted.WithLabelValues(scope).Inc() }})
}
