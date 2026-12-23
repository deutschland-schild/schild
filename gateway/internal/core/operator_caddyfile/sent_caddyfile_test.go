package operator_caddyfile

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
)

func testRoute(id, upstream string) routes.Route {
	return routes.Route{ID: id, Hosts: []string{id + ".example"}, Upstreams: []string{upstream}, TLS: routes.TLSOff}
}

// splitRoutes finds what schild wrote behind a Caddyfile and gives the text
// before it back as it was. What schild wrote is known by the digest of its
// header line, and blocks of a build before that line only when they are
// the routes the gateway holds. A text that only looks like schild's stays
// part of the Caddyfile. (Before, everything behind the first line that
// started like the block of a route was taken for schild's and replaced by
// the next load: review round 2, finding G.)
func TestSplitRoutes(t *testing.T) {
	rendered := routes.RenderCaddyfile([]routes.Route{testRoute("shop", "http://127.0.0.1:9001")})
	other := routes.RenderCaddyfile([]routes.Route{testRoute("blog", "http://127.0.0.1:9002")})
	header := routesHeader(rendered)
	site := "b.example {\n\trespond ok\n}\n"
	for _, tc := range []struct{ name, text, legacy, base, generated string }{
		{"no routes", "a {\n}\n", "", "a {\n}\n", ""},
		{"routes behind the header", "a {\n}\n\n" + header + rendered, "", "a {\n}\n", rendered},
		{"nothing before the routes", header + rendered, "", "", rendered},
		{"routes of the build before, the ones the gateway holds", "a {\n}\n\n" + rendered, rendered, "a {\n}\n", rendered},
		{"routes of the build before, others than the gateway holds", "a {\n}\n\n" + rendered, other, "a {\n}\n\n" + rendered, ""},
		{"routes of the build before, nothing known of them", "a {\n}\n\n" + rendered, "", "a {\n}\n\n" + rendered, ""},
		{"a comment that starts like the block of a route, then a site", "a {\n}\n# schild-route: mine\n" + site, rendered, "a {\n}\n# schild-route: mine\n" + site, ""},
		{"the header of other blocks", "a {\n}\n\n" + routesHeader(other) + rendered, "", "a {\n}\n\n" + routesHeader(other) + rendered, ""},
		{"a site behind the blocks of the header", "a {\n}\n\n" + header + rendered + site, "", "a {\n}\n\n" + header + rendered + site, ""},
		{"blocks changed by hand", "a {\n}\n\n" + header + strings.Replace(rendered, "9001", "9009", 1), "", "a {\n}\n\n" + header + strings.Replace(rendered, "9001", "9009", 1), ""},
		{"a line that looks like the header, then schild's", "# schild-routes: sha256=00 mine\na {\n}\n\n" + header + rendered, "", "# schild-routes: sha256=00 mine\na {\n}\n", rendered},
		{"a comment that only looks like the mark", "a {\n\t# not a # schild-route: x\n}\n", "", "a {\n\t# not a # schild-route: x\n}\n", ""},
	} {
		base, generated := splitRoutes([]byte(tc.text), tc.legacy)
		if string(base) != tc.base || string(generated) != tc.generated {
			t.Errorf("%s: before %q, routes %q; want %q and %q", tc.name, base, generated, tc.base, tc.generated)
		}
	}
}
