package impl

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

func serviceBehind(t *testing.T, proxies ...string) *HotPathService {
	t.Helper()
	resolver, err := clientip.New(proxies, nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewHotPathService(config.HotPathConfig{}, &HotPathState{Gate: request_path.New(request_path.Settings{Resolver: resolver})}, resolver)
}

// Blocking a proxy would block everyone behind it, and blocking this host the operator.
func TestGatewayAddresses(t *testing.T) {
	of := serviceBehind(t, "198.51.100.2/32", "2001:db8:1:2::5/128").GatewayAddresses()
	for client, want := range map[string]bool{
		"198.51.100.2/32":   true,
		"198.51.100.3/32":   false,
		"2001:db8:1:2::/64": true, // one proxy in the /64 is enough
		"2001:db8:1:3::/64": false,
		"127.0.0.1/32":      true,
	} {
		if got := of(netip.MustParsePrefix(client)); got != want {
			t.Errorf("%s: %v, want %v", client, got, want)
		}
	}
}

// With a list that is too broad nobody is a proxy, so nobody picks an address.
func TestClientOfBehindATooBroadList(t *testing.T) {
	r := &http.Request{RemoteAddr: "198.51.100.2:4711", Header: http.Header{"X-Forwarded-For": {"203.0.113.7"}}}
	if s := serviceBehind(t, "198.51.100.2/32"); s.ProxiesTooBroad() || s.ClientOf(r).IP.String() != "203.0.113.7" {
		t.Errorf("behind a proxy the client is %+v", s.ClientOf(r))
	}
	if s := serviceBehind(t, "0.0.0.0/0"); !s.ProxiesTooBroad() || s.ClientOf(r).IP.String() != "198.51.100.2" {
		t.Errorf("behind a list that is too broad the client is %+v", s.ClientOf(r))
	}
}
