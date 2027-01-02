package internal

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// secretsEverywhere has one secret of every kind the page must not show: in a field nobody here
// knows, in one that is hidden on purpose, and in the parts of a URL that hold one.
const secretsEverywhere = `{
	"admin": {"listen": "SECRET-admin"},
	"storage": {"password": "SECRET-storage"},
	"apps": {
		"schild": {"modules": {"export": {"otlp": {"headers": {"X": "SECRET-schild"}}}}},
		"tls": {"automation": {"policies": [{"issuers": [{"challenges": {"dns": {"provider": {"api_token": "SECRET-dns"}}}}]}]}},
		"plugin": {"key": "SECRET-app"},
		"http": {
			"https_port": 8443,
			"grace_period": "30s",
			"unknown": "SECRET-http",
			"servers": {
				"broken": "SECRET-server",
				"srv0": {
					"listen": [":443"],
					"read_timeout": {"not": "SECRET-shape"},
					"trusted_proxies": {"source": "SECRET-source", "ranges": ["SECRET-ranges"]},
					"logs": {"logger_names": {"a": "SECRET-logs"}},
					"routes": [{
						"match": [{"host": ["shop.example"], "header": {"X-Key": ["SECRET-matcher"]}}],
						"name": "SECRET-route",
						"handle": [
							{"handler": "subroute", "unknown": "SECRET-subroute", "routes": [{"handle": [
								{"handler": "schild", "website": "shop.example", "label": "Shop", "waf": {"crs": "detect"}},
								{"handler": "authentication", "providers": {"http_basic": {"accounts": [{"username": "SECRET-user", "password": "SECRET-hash"}]}}},
								{"handler": "headers", "request": {"set": {"Authorization": ["SECRET-header"]}}},
								{"handler": "vars", "root": "/srv/shop", "token": "SECRET-vars"},
								{"handler": "encode", "encodings": {"gzip": {"level": "SECRET-level"}, "zstd": {}}},
								{"handler": "static_response", "body": "SECRET-body", "status_code": 302,
									"headers": {"Location": ["https://login.example/SECRET-path?t=SECRET-query"], "Set-Cookie": ["SECRET-cookie"]}},
								{"handler": "plugin", "nested": [{"deep": "SECRET-plugin"}]},
								{"handler": "reverse_proxy", "upstreams": [{"dial": "app:8080", "max_requests": "SECRET-upstream"}, {"dial": "SECRET-dial:x@app:80"}],
									"transport": {"protocol": "http", "proxy": "SECRET-transport"},
									"headers": {"request": {"set": {"X-Api-Key": ["SECRET-key"]}}}}
							]}]}
						]
					}],
					"errors": {"routes": [{"handle": [{"handler": "static_response", "body": "SECRET-error"}]}], "x": "SECRET-errors"}
				}
			}
		}
	}
}`

func TestNoSecretIsShown(t *testing.T) {
	all, err := settingsOfCaddy([]byte(secretsEverywhere))
	if err != nil {
		t.Fatal(err)
	}
	key := &[16]byte{1}
	shown := map[string]string{}
	for i := range all {
		all[i] = all[i].withDigest(key)
		if s := all[i]; s.Hidden {
			if s.Value != "" || s.HiddenDigest == "" {
				t.Errorf("hidden: %+v", s)
			}
		} else {
			shown[s.Place+" "+s.Path] = s.Value
		}
	}
	answer, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(answer), "SECRET"); i >= 0 {
		t.Errorf("the answer has a secret: %s", answer[max(0, i-200):min(len(answer), i+40)])
	}
	for name, want := range map[string]string{
		" https_port":                 "8443",
		" grace_period":               "30s",
		":443 listen":                 ":443",
		"shop.example schild.website": "shop.example",
		"shop.example schild.label":   "Shop",
		"shop.example schild.waf.crs": "detect",
		"shop.example root":           "/srv/shop",
		"shop.example encode":         "gzip zstd",
		"shop.example redir":          "https://login.example/…",
		"shop.example redir.status":   "302",
		"shop.example reverse_proxy":  "app:8080",
	} {
		if shown[name] != want {
			t.Errorf("%s: %q, want %q", name, shown[name], want)
		}
	}
}

// Every secret of the config is a difference when only it is another one, apart from what belongs
// to one gateway or is listed elsewhere.
func TestAnotherSecretIsADifference(t *testing.T) {
	digests := func(config string) map[settingName]setting {
		all, err := settingsOfCaddy([]byte(config))
		if err != nil {
			t.Fatal(err)
		}
		by := map[settingName]setting{}
		for _, s := range all {
			if _, twice := by[s.settingName]; twice {
				t.Fatalf("%+v is there twice", s.settingName)
			}
			by[s.settingName] = s.withDigest(&[16]byte{1})
		}
		return by
	}
	before := digests(secretsEverywhere)
	notHere := []string{"admin", "storage", "schild"} // not compared, or in the list of schild
	for _, part := range strings.Split(secretsEverywhere, "SECRET-")[1:] {
		name, _, _ := strings.Cut(strings.FieldsFunc(part, func(c rune) bool { return strings.ContainsRune("\"@:&", c) })[0], "\\")
		after := digests(strings.Replace(secretsEverywhere, "SECRET-"+name, "OTHER-"+name, 1))
		differs := len(after) != len(before)
		for id, s := range before {
			differs = differs || after[id] != s
		}
		want := !slices.Contains(notHere, name)
		if differs != want {
			t.Errorf("another secret %s: differs %v, want %v", name, differs, want)
		}
	}
}

// What looks like a URL, or like a part of one, shows a host at most.
func TestCredentialsInValues(t *testing.T) {
	name := settingName{Area: areaWebsite, Place: "shop.example", Path: "redir"}
	for value, want := range map[string]string{ // "" is hidden
		"https://hooks.example/services/T0/B0/S": "https://hooks.example/…",
		"https://h.example/x?S":                  "https://h.example/…",
		"https://h.example?token=S":              "https://h.example/…",
		"https://h.example/x#access_token=S":     "https://h.example/…",
		"https://h.example/x;jsessionid=S":       "https://h.example/…",
		"https://h.example/x%3Ftoken%3DS":        "https://h.example/…",
		"HTTPS://h.example/S":                    "HTTPS://h.example/…",
		"https://user:pa/S@h.example/":           "",
		"https://user:pa S@h.example/":           "",
		"https://h.example/x?token=a S":          "",
		"https://h.example S?x":                  "",
		"//user:S@h.example/":                    "",
		"//h.example/S":                          "",
		"user:S@h.example/":                      "",
		"https:%2F%2Fuser:S@h.example/":          "",
		"/login?token=S":                         "",
		"/login%3Ftoken=S":                       "",
		"https://h.example:8443":                 "https://h.example:8443",
		"https://www.{host}{uri}":                "https://www.{host}{uri}",
		"https://{env.HOST}/":                    "https://{env.HOST}/",
		"/new":                                   "/new",
		"nats://a:4222 tls://b:4222":             "nats://a:4222 tls://b:4222",
		"127.0.0.1/32 ::1/128":                   "127.0.0.1/32 ::1/128",
	} {
		got := shownSetting(name, value, fromCaddyfile)
		if got.Hidden != (want == "") || got.Value != want {
			t.Errorf("%s: %q, hidden %v; want %q", value, got.Value, got.Hidden, want)
		}
		if whole := got.Value == value; whole != (got.sum == [32]byte{}) {
			t.Errorf("%s: a value that is not shown whole needs its hash", value)
		}
	}
}

// Whatever a Caddyfile has, another gateway takes the answer.
func TestOwnAnswerIsValid(t *testing.T) {
	long := strings.Repeat("a.example, ", 40)
	site := func(host, root string) string {
		raw, _ := json.Marshal(root)
		return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"vars","root":` + string(raw) + `}]}`
	}
	all, err := settingsOfCaddy([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[` +
		site(long+"one.example", "/a") + "," + site(long+"two.example", "/b") + "," +
		site("c.example", strings.Repeat("\u0001", 1500)) + "," + site("d.example", "/\u202e") + `]}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for i := range all {
		all[i] = all[i].withDigest(&[16]byte{1})
	}
	raw, err := answerWith(settingsOfGateway{SitesKnown: true, Settings: all})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := readAnswer(raw); !ok || len(all) != 4 {
		t.Errorf("%d settings, refused: %s", len(all), raw)
	}
}

// What is not shown as it stands is a difference all the same.
func TestSmallDifferencesShow(t *testing.T) {
	for _, pair := range [][2]string{
		{`"idle_timeout":"1d"`, `"idle_timeout":"2d"`},
		{`"routes":[{"match":[{"host":["a"]},{"host":["b"]}],"handle":[{"handler":"vars","root":"/x"}]}]`,
			`"routes":[{"match":[{"host":["c"]},{"host":["b"]}],"handle":[{"handler":"vars","root":"/x"}]}]`},
		{`"routes":[{"handle":[{"handler":"encode","encodings":{"gzip":{},"zstd":{}},"prefer":["gzip","zstd"]}]}]`,
			`"routes":[{"handle":[{"handler":"encode","encodings":{"gzip":{},"zstd":{}},"prefer":["zstd","gzip"]}]}]`},
	} {
		var lists [2][]setting
		for i, server := range pair {
			var err error
			if lists[i], err = settingsOfCaddy([]byte(`{"apps":{"http":{"servers":{"srv0":{` + server + `}}}}}`)); err != nil {
				t.Fatal(err)
			}
		}
		if slices.Equal(lists[0], lists[1]) {
			t.Errorf("no difference: %s and %s", pair[0], pair[1])
		}
	}
}
