package impl

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// Who the client of a request is, from the proxies in front (FEAT-01).

// NewResolver takes the proxies of the config.
func NewResolver(c modules.SchildCore) (*clientip.Resolver, error) {
	resolver, err := clientip.New(c.Proxies.Trusted, c.Proxies.Headers)
	if err != nil {
		return nil, err
	}
	if broad := resolver.TooBroad(); len(broad) > 0 {
		// G5, FEAT-01: a too broad trusted proxy list would let anybody pick the
		// client address, so forwarding headers are ignored and every client
		// counts as its TCP peer until it is fixed.
		c.Log.Error("trusted_proxies in the Caddyfile is too broad: forwarding headers are ignored, every client counts as its TCP peer", "ranges", strings.Join(broad, ","))
	}
	return resolver, nil
}

// resolver is the one of the config that runs.
func (s *HotPathState) resolver() *clientip.Resolver { return s.Gate.Settings().Resolver }

func (s *HotPathService) ClientOf(r *http.Request) clientip.Result {
	return s.state.resolver().Resolve(r)
}

func (s *HotPathService) ProxiesTooBroad() bool { return len(s.state.resolver().TooBroad()) > 0 }

func (s *HotPathService) GatewayAddresses() func(client netip.Prefix) bool {
	var host []netip.Addr
	if addresses, err := net.InterfaceAddrs(); err == nil {
		for _, x := range addresses {
			if p, err := netip.ParsePrefix(x.String()); err == nil {
				host = append(host, p.Addr().Unmap())
			}
		}
	}
	resolver := s.state.resolver()
	return func(client netip.Prefix) bool {
		if resolver.TrustedOverlaps(client) {
			return true
		}
		for _, h := range host {
			if client.Contains(h) {
				return true
			}
		}
		return false
	}
}
