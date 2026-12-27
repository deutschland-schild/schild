//go:build !release

package reload_bench

import (
	"strings"

	"github.com/deutschland-schild/schild/contract/routes"
)

const GroupCaddyfile = "{\n\tauto_https off\n\thttp_port {port}\n\tshutdown_delay 1ms\n\tgrace_period 1s\n}\n\nhttp://shop.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"

func TestRoute(id, upstream string) routes.Route {
	return routes.Route{ID: id, Hosts: []string{id + ".example"}, Upstreams: []string{upstream}, TLS: routes.TLSOff}
}

// The declarative routes with a Caddy that runs: what a load that half
// failed leaves, and which Caddyfile the routes are put behind. A process
// runs one Caddy, so these tests are not parallel and one gateway loads.

// BenchRoute is a route to the backend of the bench, on its HTTP port.
func BenchRoute(b *ReloadBench, id string) routes.Route {
	return TestRoute(id, b.Backend.URL)
}

// served reports whether a request for host reaches the backend.
func (b *ReloadBench) Served(host string) bool {
	b.T.Helper()
	_, body := b.Body(host)
	return body == "app ok"
}

// fill puts the port and the backend of the bench into a Caddyfile.
func (b *ReloadBench) Fill(caddyfile string) []byte {
	return []byte(strings.NewReplacer("{backend}", strings.TrimPrefix(b.Backend.URL, "http://"), "{port}", strings.TrimPrefix(b.IngressAddr, "127.0.0.1:")).Replace(caddyfile))
}

// load is a change of the Caddyfile and `schild reload`.
func (b *ReloadBench) Load(caddyfile string) {
	b.T.Helper()
	b.Write(caddyfile)
	if _, err := b.Reload(); err != nil {
		b.T.Fatal(err)
	}
}

const SentSite = "\nhttp://sent.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
