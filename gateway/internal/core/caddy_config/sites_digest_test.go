package caddy_config

import "testing"

func TestSitesDigest(t *testing.T) {
	const config = `{"admin":{"listen":"a"},"storage":{"root":"/a"},"apps":{"schild":{"node_name":"a"},"http":{"servers":{"srv0":{"listen":["10.0.0.1:443"],"routes":[{"handle":[{"handler":"schild","waf":{"crs":"block"}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:3000"}]}]}]}}}}}`
	digest := sitesDigest([]byte(config))
	if len(digest) != 64 {
		t.Fatalf("the digest is %q", digest)
	}
	for name, c := range map[string]struct {
		config string
		same   bool
	}{
		"what each gateway has for itself": {`{"admin":{"listen":"b"},"logging":{},"storage":{"root":"/b"},"apps":{"schild":{"node_name":"b"},"http":{"servers":{"srv0":{"listen":["10.0.0.2:443"],"routes":[{"handle":[{"handler":"schild","waf":{"crs":"block"}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:3000"}]}]}]}}}}}`, true},
		"the schild block of a website":    {`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":[{"handler":"schild","waf":{"crs":"detect"}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:3000"}]}]}]}}}}}`, false},
		"another upstream":                 {`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":[{"handler":"schild","waf":{"crs":"block"}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:3000"}]}]}]}}}}}`, false},
		"another port":                     {`{"apps":{"http":{"servers":{"srv0":{"listen":[":8443"],"routes":[{"handle":[{"handler":"schild","waf":{"crs":"block"}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:3000"}]}]}]}}}}}`, false},
	} {
		if same := sitesDigest([]byte(c.config)) == digest; same != c.same {
			t.Errorf("%s: the same digest is %v, want %v", name, same, c.same)
		}
	}
	if got := sitesDigest(nil); got != "" {
		t.Errorf("no config has the digest %q", got)
	}
}
