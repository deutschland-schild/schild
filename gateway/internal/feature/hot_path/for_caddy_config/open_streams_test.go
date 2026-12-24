package for_caddy_config

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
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
	KeepStreams(config)
	got := map[string]time.Duration{}
	delaysOf(t, config, got)
	want := map[string]time.Duration{"a:1": 5 * time.Minute, "b:1": 5 * time.Minute, "c:1": time.Minute, "d:1": 5 * time.Minute, "e:1": 5 * time.Minute}
	if !maps.Equal(got, want) {
		t.Fatalf("the delays are %v, want %v", got, want)
	}
}

func TestKeepStreamsWithoutServers(t *testing.T) {
	for _, config := range []map[string]any{{}, {"apps": map[string]any{}}, {"apps": map[string]any{"http": map[string]any{}}}} {
		KeepStreams(config)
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
