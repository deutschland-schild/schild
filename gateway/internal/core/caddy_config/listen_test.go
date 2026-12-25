package caddy_config

import (
	"slices"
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
