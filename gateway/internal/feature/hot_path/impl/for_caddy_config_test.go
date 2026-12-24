package impl_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
)

// Every reverse_proxy keeps its streams for 5 minutes, wherever it stands, and a value of
// the operator stays. (AC-15 of RFC-0174)
func TestKeepStreams(t *testing.T) {
	const operator = `{"apps":{"http":{"servers":{"srv0":{
		"routes":[{"handle":[{"handler":"subroute","routes":[{"handle":[
			{"handler":"reverse_proxy","upstreams":[{"dial":"a:1"}],"handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"b:1"}]}]}]}]},
			{"handler":"reverse_proxy","upstreams":[{"dial":"c:1"}],"stream_close_delay":60000000000},
			{"handler":"static_response","body":"reverse_proxy"}]}]}]}],
		"errors":{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"d:1"}]}]}]},
		"named_routes":{"app":{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"e:1"}]}]}}}}}}}`
	var config map[string]any
	if err := json.Unmarshal([]byte(operator), &config); err != nil {
		t.Fatal(err)
	}
	impl.KeepStreams(config)
	got := map[string]time.Duration{}
	delaysOf(t, config, got)
	want := map[string]time.Duration{"a:1": 5 * time.Minute, "b:1": 5 * time.Minute, "c:1": time.Minute, "d:1": 5 * time.Minute, "e:1": 5 * time.Minute}
	if !maps.Equal(got, want) {
		t.Fatalf("the delays are %v, want %v", got, want)
	}
}

func TestKeepStreamsWithoutServers(t *testing.T) {
	for _, config := range []map[string]any{{}, {"apps": map[string]any{}}, {"apps": map[string]any{"http": map[string]any{}}}} {
		impl.KeepStreams(config)
	}
}

// delaysOf reads the delays as Caddy does.
func delaysOf(t *testing.T, part any, delays map[string]time.Duration) {
	t.Helper()
	switch part := part.(type) {
	case []any:
		for _, p := range part {
			delaysOf(t, p, delays)
		}
	case map[string]any:
		if part["handler"] == "reverse_proxy" {
			text, err := json.Marshal(part)
			if err != nil {
				t.Fatal(err)
			}
			var proxy reverseproxy.Handler
			if err := json.Unmarshal(text, &proxy); err != nil {
				t.Fatal(err)
			}
			delays[proxy.Upstreams[0].Dial] = time.Duration(proxy.StreamCloseDelay)
		}
		for _, p := range part {
			delaysOf(t, p, delays)
		}
	}
}

func TestBoundStop(t *testing.T) {
	inHTTP := func(http map[string]any) map[string]any {
		return map[string]any{"apps": map[string]any{"http": http}}
	}
	for name, c := range map[string]struct{ config, want map[string]any }{
		"no value":                {inHTTP(map[string]any{}), inHTTP(map[string]any{"grace_period": "30s"})},
		"a value of the operator": {inHTTP(map[string]any{"grace_period": float64(5e9)}), inHTTP(map[string]any{"grace_period": float64(5e9)})},
		"the value of a group":    {inHTTP(map[string]any{"grace_period": "45s"}), inHTTP(map[string]any{"grace_period": "45s"})},
		"no server":               {map[string]any{"apps": map[string]any{}}, map[string]any{"apps": map[string]any{}}},
	} {
		impl.BoundStop(c.config)
		if !reflect.DeepEqual(c.config, c.want) {
			t.Errorf("%s: %v", name, c.config)
		}
	}
}

func TestTrustedProxiesWarning(t *testing.T) {
	const site = "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	plain := adapt(t, site)
	withProxies := adapt(t, "{\n\tservers {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n}\n"+site)
	if impl.TrustedProxiesWarning(plain, []string{"127.0.0.1/32", "::1/128"}) != "" {
		t.Error("warning for the loopback default")
	}
	if impl.TrustedProxiesWarning(plain, []string{"192.0.2.0/24"}) == "" {
		t.Error("no warning for a proxy Caddy does not know")
	}
	if impl.TrustedProxiesWarning(withProxies, []string{"192.0.2.0/24"}) != "" {
		t.Error("warning although the Caddyfile sets trusted_proxies")
	}
}

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := caddy_config.ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
