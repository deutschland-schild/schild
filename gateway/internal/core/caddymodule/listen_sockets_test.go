package caddymodule

import (
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestListenAddressesAreTheSockets loads Caddyfiles and compares what
// ListenAddresses says with the sockets Caddy opened.
func TestListenAddressesAreTheSockets(t *testing.T) {
	port := func() string {
		_, p, _ := net.SplitHostPort(testport.Free(t))
		return p
	}
	httpPort, httpsPort, other := port(), port(), port()
	const h12 = "\tservers {\n\t\tprotocols h1 h2\n\t}\n"
	global := func(options string) string {
		return "{\n\thttp_port " + httpPort + "\n\tskip_install_trust\n" + strings.ReplaceAll(options, "{http}", httpPort) + "}\n"
	}
	site := func(scheme, port string) string {
		return scheme + "://" + scheme + port + ".example:" + port + " {\n\ttls internal\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	}
	plain := func(port string) string {
		return "http://plain" + port + ".example:" + port + " {\n\trespond \"plain\"\n}\n"
	}
	tcp := func(ports ...string) []string {
		for i, p := range ports {
			ports[i] = ":" + p
		}
		return ports
	}
	h3 := func(port string) string { return ":" + port + " (HTTP/3)" }
	cases := []struct {
		name, caddyfile string
		want            []string
	}{
		{"https and the redirects", global("") + site("https", httpsPort), append(tcp(httpPort, httpsPort), h3(httpsPort))},
		{"with an http block on the HTTP port", global("") + site("https", httpsPort) + plain(httpPort), append(tcp(httpPort, httpsPort), h3(httpsPort))},
		{"h1 h2", global(h12) + site("https", httpsPort), tcp(httpPort, httpsPort)},
		{"h1 h2 with an http block on the HTTP port", global(h12) + site("https", httpsPort) + plain(httpPort), tcp(httpPort, httpsPort)},
		{"options of the HTTP port", global("\tservers :{http} {\n\t\tprotocols h1\n\t}\n") + site("https", httpsPort) + plain(httpPort), append(tcp(httpPort, httpsPort), h3(httpsPort))},
		{"http on another port", global("") + site("https", httpsPort) + plain(other), append(tcp(httpPort, httpsPort, other), h3(httpsPort))},
		{"https on another port", global("") + site("https", httpsPort) + site("https", other), append(tcp(httpPort, httpsPort, other), h3(httpsPort), h3(other))},
		{"http only", global("") + plain(httpPort) + plain(other), tcp(httpPort, other)},
		{"redirects off", global("\tauto_https disable_redirects\n") + site("https", httpsPort), append(tcp(httpsPort), h3(httpsPort))},
		{"automatic https off", global("\tauto_https off\n") + site("https", httpsPort), append(tcp(httpsPort), h3(httpsPort))},
		{"automatic https off, http", global("\tauto_https off\n") + plain(other), tcp(other)},
	}
	embedded_caddy.Bind(t, embedded_caddy.NewGate(t))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := embedded_caddy.Dir(t)
			ing, err := PrepareIngress(IngressOptions{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", c.caddyfile), DefaultStorage: filepath.Join(dir, "caddy")})
			if err != nil {
				t.Fatal(err)
			}
			if err := embedded_caddy.Load(ing.JSON); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = embedded_caddy.Stop() }()
			var open []string
			for _, p := range []string{httpPort, httpsPort, other} {
				if conn, err := net.Dial("tcp", "127.0.0.1:"+p); err == nil {
					_ = conn.Close()
					open = append(open, ":"+p)
				}
				// A UDP port Caddy holds cannot be bound again.
				if pc, err := net.ListenPacket("udp", ":"+p); err != nil {
					open = append(open, h3(p))
				} else {
					_ = pc.Close()
				}
			}
			sort.Strings(open)
			sort.Strings(c.want)
			if !slices.Equal(open, c.want) {
				t.Errorf("Caddy opened %q, the test expects %q", open, c.want)
			}
			got, err := ListenAddresses(ing.JSON)
			if err != nil || !slices.Equal(got, open) {
				t.Errorf("ListenAddresses: %q %v, Caddy opened %q", got, err, open)
			}
		})
	}
}
