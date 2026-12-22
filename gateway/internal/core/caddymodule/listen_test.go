package caddymodule

import (
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestListenAddresses(t *testing.T) {
	const host = `"routes":[{"match":[{"host":["a.example"]}]}]`
	for cfg, want := range map[string][]string{
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"]},"b":{"listen":["127.0.0.1:80"],"protocols":["h1"]}}}}}`: {"127.0.0.1:80", ":443", ":443 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"],"protocols":["h1","h2"]}}}}}`:                            {":443"},
		`{}`: {},
		// The HTTP port speaks no TLS, whatever the protocols of its server:
		// the server schild writes out for Caddy's redirects, and the one of
		// an http:// block.
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"],` + host + `},"schild_redirects":{"listen":[":80"]}}}}}`:                                                            {":443", ":443 (HTTP/3)", ":80"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"],` + host + `},"b":{"listen":[":80"],"protocols":["h1","h2","h3"]}}}}}`:                                              {":443", ":443 (HTTP/3)", ":80"},
		`{"apps":{"http":{"http_port":8080,"https_port":8443,"servers":{"a":{"listen":[":8443"]},"b":{"listen":[":8080"],` + host + `},"c":{"listen":[":80"],` + host + `}}}}}`: {":80", ":80 (HTTP/3)", ":8080", ":8443", ":8443 (HTTP/3)"},
		// Without TLS there is no HTTP/2 either: h2 and h3 alone open nothing.
		`{"apps":{"http":{"servers":{"a":{"listen":[":80"],"protocols":["h2","h3"]},"b":{"listen":[":81"],"protocols":["h2c"]}}}}}`: {":81"},
		// Another port: TLS with a host Caddy manages a certificate for, or
		// with a connection policy.
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],` + host + `}}}}}`:                                                      {":8443", ":8443 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"]}}}}}`:                                                                   {":8443"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],"automatic_https":{"skip":["a.example"]},` + host + `}}}}}`:             {":8443"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],"automatic_https":{"disable":true},` + host + `}}}}}`:                   {":8443"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"],"automatic_https":{"disable":true}}}}}}`:                                 {":443"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],"automatic_https":{"disable":true},"tls_connection_policies":[{}]}}}}}`: {":8443", ":8443 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],"tls_connection_policies":[{}],"protocols":["h2"]}}}}}`:                 {":8443"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443"],"tls_connection_policies":[{}],"protocols":["h3"]}}}}}`:                 {":8443 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":443"],"tls_connection_policies":[]}}}}}`:                                       {":443"},
		// Protocols per listen address.
		`{"apps":{"http":{"servers":{"a":{"listen":[":443",":8443"],"listen_protocols":[["h1"],null],` + host + `}}}}}`:                     {":443", ":8443", ":8443 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":443",":8443"],"protocols":["h1"],"listen_protocols":[["h3",""],[]],` + host + `}}}}}`: {":443", ":443 (HTTP/3)", ":8443"},
		// A range with the HTTP port in it is listed port by port.
		`{"apps":{"http":{"servers":{"a":{"listen":[":79-81",":8443"],` + host + `}}}}}`: {":79", ":79 (HTTP/3)", ":80", ":81", ":81 (HTTP/3)", ":8443", ":8443 (HTTP/3)"},
		// Caddy takes a range with the HTTP port in it for the HTTP port alone.
		`{"apps":{"http":{"servers":{"a":{"listen":[":79-81"],` + host + `}}}}}`:                             {":79", ":80", ":81"},
		`{"apps":{"http":{"servers":{"a":{"listen":[":8443-8445"],` + host + `}}}}}`:                         {":8443-8445", ":8443-8445 (HTTP/3)"},
		`{"apps":{"http":{"servers":{"a":{"listen":["unix//run/x.sock"],"tls_connection_policies":[{}]}}}}}`: {"unix//run/x.sock"},
	} {
		got, err := ListenAddresses([]byte(cfg))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q %v, want %q", cfg, got, err, want)
		}
	}
	if _, err := ListenAddresses([]byte(`{"apps":{"http":{"servers":{"a":{"listen":[":x-y"]}}}}}`)); err == nil {
		t.Fatal("an address that is none")
	}
}

// TestListenAddressesAreTheSockets loads Caddyfiles and compares what
// ListenAddresses says with the sockets Caddy opened.
func TestListenAddressesAreTheSockets(t *testing.T) {
	port := func() string {
		_, p, _ := net.SplitHostPort(freePort(t))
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
	bind(t, testGate(t))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := caddyDir(t)
			ing, err := PrepareIngress(IngressOptions{Caddyfile: writeFile(t, dir, "Caddyfile", c.caddyfile), DefaultStorage: filepath.Join(dir, "caddy")})
			if err != nil {
				t.Fatal(err)
			}
			if err := Load(ing.JSON); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = Stop() }()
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

func TestSiteListenerOn(t *testing.T) {
	cfg := func(listen string) []byte {
		return []byte(`{"apps":{"http":{"servers":{"a":{"listen":["` + listen + `"]}}}}}`)
	}
	for _, c := range []struct {
		site, own string
		same      bool
	}{
		{":8788", "127.0.0.1:8788", true},
		{"127.0.0.1:8788", "127.0.0.1:8788", true},
		{"127.0.0.1:8788", "localhost:8788", true},
		{"127.0.0.1:8788", "0.0.0.0:8788", true},
		{"127.0.0.1:8788", "[::]:8788", true},
		{"[::1]:8788", "[::1]:8788", true},
		{":8780-8790", "127.0.0.1:8788", true},
		{"10.0.0.1:8788", "127.0.0.1:8788", false},
		{":443", "127.0.0.1:8788", false},
		{":8780-8787", "127.0.0.1:8788", false},
		{"unix//run/a.sock", "127.0.0.1:8788", false},
	} {
		got, err := SiteListenerOn(cfg(c.site), c.own)
		if err != nil || (got != "") != c.same {
			t.Errorf("site on %s, schild on %s: %q, %v, want the same: %v", c.site, c.own, got, err, c.same)
		}
	}
}
