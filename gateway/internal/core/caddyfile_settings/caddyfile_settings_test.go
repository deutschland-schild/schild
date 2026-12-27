package caddyfile_settings_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddyfile_settings"
)

// state reads itself from one word, as the state of a rule repository does.
type state struct{ word string }

func (s *state) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &s.word); err != nil {
		return err
	}
	if s.word != "detect" && s.word != "block" {
		return errors.New("a state is detect or block")
	}
	return nil
}

type entry struct {
	IP    string `json:"ip"`
	Label string `json:"label"`
}

type named struct {
	ID    string `json:"id" caddyfile:"argument"`
	Limit int    `json:"limit"`
}

type counted struct {
	Count int `json:"count" caddyfile:"dashboard"`
}

type listener struct {
	Enabled *bool          `json:"enabled" caddyfile:"switch"`
	Listen  string         `json:"listen" caddyfile:"argument"`
	Peers   []string       `json:"peers" caddyfile:"argument"`
	Wait    caddy.Duration `json:"wait"`
}

type embedded struct {
	Listen string `json:"listen"`
}

type settings struct {
	embedded
	Enabled *bool    `json:"enabled"`
	Minutes int      `json:"minutes" caddyfile:"dashboard"`
	Factor  *float64 `json:"factor,omitempty"`
	Hosts   []string `json:"hosts"`
	State   state    `json:"state,omitzero" caddyfile:"dashboard"`
	Keep    any      `json:"keep"`
	TLS     struct {
		Cert string `json:"cert"`
	} `json:"tls"`
	Headers map[string]string `json:"headers"`
	Limits  map[string]entry  `json:"limits"`
	Entries []entry           `json:"entries"`
	Limit   []named           `json:"limit"`
	API     listener          `json:"api"`
	Pair    struct {
		Cert string `json:"cert" caddyfile:"argument"`
		Key  string `json:"key" caddyfile:"argument"`
	} `json:"pair"`
	Rules     []named `json:"rules" caddyfile:"each=rule"`
	Scenarios struct {
		Probing counted `json:"probing"`
		Crawl   counted `json:"crawl"`
	} `json:"scenarios" caddyfile:"each=scenario"`
	Modes   map[string]string `json:"modes" caddyfile:"each=mode_of"`
	MaxSize int64             `json:"max_size" caddyfile:"dashboard,size"`
	Hidden  string            `json:"-"`
}

func read(t *testing.T, text string) (string, error) {
	t.Helper()
	d := caddyfile.NewTestDispenser(text)
	d.Next()
	got, err := caddyfile_settings.Read(d, reflect.TypeFor[settings]())
	if err != nil {
		return "", err
	}
	if d.Next() {
		t.Errorf("%q is left over", d.Val())
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), nil
}

func TestRead(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"no block":         {"mod", `{}`},
		"empty block":      {"mod {\n}", `{}`},
		"embedded":         {"mod {\nlisten 127.0.0.1:1\n}", `{"listen":"127.0.0.1:1"}`},
		"numbers":          {"mod {\nminutes 5\nfactor 1.5\n}", `{"factor":1.5,"minutes":5}`},
		"off":              {"mod {\nenabled off\n}", `{"enabled":false}`},
		"the name is on":   {"mod {\nenabled\nminutes 5\n}", `{"enabled":true,"minutes":5}`},
		"a list":           {"mod {\nhosts a b\nhosts c\n}", `{"hosts":["a","b","c"]}`},
		"an empty list":    {"mod {\nhosts\n}", `{"hosts":[]}`},
		"named blocks":     {"mod {\nlimit a {\nlimit 5\n}\nlimit b\n}", `{"limit":[{"id":"a","limit":5},{"id":"b"}]}`},
		"each of a list":   {"mod {\nrule a {\nlimit 5\n}\nrule b\n}", `{"rules":[{"id":"a","limit":5},{"id":"b"}]}`},
		"each of a struct": {"mod {\nscenario crawl {\ncount 1\n}\nscenario probing {\ncount dashboard\n}\n}", `{"scenarios":{"crawl":{"count":1},"probing":{}}}`},
		"each of a map":    {"mod {\nmode_of a off\nmode_of b block\n}", `{"modes":{"a":"off","b":"block"}}`},
		"switched on":      {"mod {\napi\n}", `{"api":{"enabled":true}}`},
		"switched off":     {"mod {\napi off\nminutes 1\n}", `{"api":{"enabled":false},"minutes":1}`},
		"arguments":        {"mod {\napi :1 a b {\nwait 1h30m\n}\n}", `{"api":{"enabled":true,"listen":":1","peers":["a","b"],"wait":"1h30m"}}`},
		"two in order":     {"mod {\npair c.pem k.pem\n}", `{"pair":{"cert":"c.pem","key":"k.pem"}}`},
		"days":             {"mod {\napi {\nwait 7d\n}\n}", `{"api":{"enabled":true,"wait":"7d"}}`},
		"a size":           {"mod {\nmax_size 10MB\n}", `{"max_size":10000000}`},
		"a binary size":    {"mod {\nmax_size 64MiB\n}", `{"max_size":67108864}`},
		"a size, later":    {"mod {\nmax_size dashboard\n}", `{}`},
		"reads itself":     {"mod {\nstate detect\n}", `{"state":"detect"}`},
		"dashboard":        {"mod {\nstate dashboard\nminutes dashboard\nlisten x\n}", `{"listen":"x"}`},
		"a number or word": {"mod {\nkeep unlimited\n}", `{"keep":"unlimited"}`},
		"a number":         {"mod {\nkeep 30\n}", `{"keep":30}`},
		"a struct":         {"mod {\ntls {\ncert /c\n}\nminutes 1\n}", `{"minutes":1,"tls":{"cert":"/c"}}`},
		"a map":            {"mod {\nheaders {\nX-A b\n}\n}", `{"headers":{"X-A":"b"}}`},
		"a map of structs": {"mod {\nlimits {\nlogin {\nip 1\n}\n}\n}", `{"limits":{"login":{"ip":"1"}}}`},
		"structs":          {"mod {\nentries {\nip 1\nlabel \"my office\"\n}\nentries {\nip 2\n}\n}", `{"entries":[{"ip":"1","label":"my office"},{"ip":"2"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := read(t, c.text)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestReadRefuses(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"an unknown name":       {"mod {\nlisten_on x\n}", `mod has no setting "listen_on", it has: api, enabled, `},
		"an unknown inner name": {"mod {\ntls {\nkey x\n}\n}", `tls has no setting "key"`},
		"a hidden field":        {"mod {\nHidden x\n}", `no setting "Hidden"`},
		"no value":              {"mod {\nlisten\n}", "wrong argument count"},
		"two values":            {"mod {\nlisten a b\n}", "wrong argument count"},
		"a word for a number":   {"mod {\nminutes 5m\n}", `minutes is a whole number, not "5m"`},
		"a word for a switch":   {"mod {\nenabled maybe\n}", `enabled is on or off, not "maybe"`},
		"a wrong state":         {"mod {\nstate loud\n}", "a state is detect or block"},
		"twice":                 {"mod {\nminutes 1\nminutes 2\n}", "minutes is there twice"},
		"dashboard, elsewhere":  {"mod {\nfactor dashboard\n}", `factor is a number, not "dashboard"`},
		"dashboard and a value": {"mod {\nminutes dashboard\nminutes 5\n}", "minutes is there twice"},
		"a block for a value":   {"mod {\nlisten a {\nb c\n}\n}", "a block is not expected"},
		"an argument":           {"mod x", "wrong argument count"},
		"no name of an entry":   {"mod {\nlimit\n}", "wrong argument count"},
		"a block after off":     {"mod {\napi off {\nwait 1s\n}\n}", "a block is not expected"},
		"an argument after off": {"mod {\napi off x\n}", "wrong argument count"},
		"too many arguments":    {"mod {\npair a b c\n}", "wrong argument count"},
		"an argument inside":    {"mod {\npair {\ncert a\n}\n}", "cert stands behind the name: pair <cert>"},
		"a switch inside":       {"mod {\napi {\nenabled off\n}\n}", "`api off`"},
		"no such scenario":      {"mod {\nscenario loud {\ncount 1\n}\n}", `there is no scenario "loud", there are: crawl, probing`},
		"a scenario twice":      {"mod {\nscenario crawl\nscenario crawl\n}", "scenario crawl is there twice"},
		"a scenario, unnamed":   {"mod {\nscenario {\ncount 1\n}\n}", "wrong argument count"},
		"the word of the JSON":  {"mod {\nrules a\n}", `no setting "rules"`},
		"no unit":               {"mod {\napi {\nwait 90\n}\n}", "missing unit"},
		"no size":               {"mod {\nmax_size big\n}", "max_size is a size such as 10MB"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := read(t, c.text)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "Testfile:") {
				t.Errorf("the error does not say the line: %v", err)
			}
		})
	}
}
