package internal

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
)

// area is the part of the Caddyfile a setting stands in.
type area string

const (
	areaSchild  area = "schild"  // schild { … } in the global options
	areaWebsite area = "website" // a site block
	areaCaddy   area = "caddy"   // the options of Caddy
	areaRules   area = "rules"   // rules.d
)

// ofSites: a gateway knows such a setting only when it knows its sites.
func (a area) ofSites() bool { return a == areaWebsite || a == areaCaddy }

// source is where the value of a setting comes from.
type source string

const (
	fromCaddyfile source = "caddyfile"
	fromDashboard source = "dashboard" // or over an API
	fromDefault   source = "default"
	// sourceUnknown is for the settings of the gateway itself, whose defaults the core has filled
	// in before anybody else sees them.
	sourceUnknown source = ""
)

// settingName is what two gateways compare a setting by.
type settingName struct {
	Area area `json:"area"`
	// Place is the website, or the listener of Caddy. Empty for the settings of schild.
	Place string `json:"place,omitempty"`
	// Path is the setting in it. One that ends in .* stands for all the rest of a block.
	Path string `json:"path"`
}

// setting is a setting of one gateway, as the gateways send it to each other
// (contracts/cluster.md section 14).
type setting struct {
	settingName
	Value  string `json:"value,omitempty"`
	Source source `json:"source,omitempty"`
	// Hidden: the value is not shown, because it could be a secret. HiddenDigest then says
	// whether two gateways have the same, also when only a part of a URL is left out of Value.
	// A gateway without a group has none.
	Hidden       bool   `json:"hidden,omitempty"`
	HiddenDigest string `json:"hidden_digest,omitempty"`

	// sum is the hash of a value that is hidden or in part, until withDigest. It never leaves the gateway: without a
	// key anybody could try values.
	sum [sha256.Size]byte
}

// Bounds of what is shown, and of what another gateway sends.
const (
	maxValue  = 2000
	maxName   = 300
	digestLen = 16
)

// shownSetting hides the value after all when it is too long or could hold a credential.
func shownSetting(name settingName, value string, from source) setting {
	raw, _ := json.Marshal(value) // a string
	shown, ok := withoutCredentials(value)
	if shown = printable(shown); !ok || len(shown) > maxValue {
		return hiddenSetting(name, raw, from)
	}
	s := setting{settingName: name.bounded(), Value: shown, Source: from}
	if shown != value {
		s.sum = sha256.Sum256(raw)
	}
	return s
}

// hiddenSetting keeps a hash of value and nothing else of it.
func hiddenSetting(name settingName, value json.RawMessage, from source) setting {
	return setting{settingName: name.bounded(), Hidden: true, Source: from, sum: sha256.Sum256(sortedKeys(value))}
}

// sortedKeys is a JSON value with its keys in order, so that the same value has the same hash.
func sortedKeys(value json.RawMessage) []byte {
	var parsed any
	d := json.NewDecoder(bytes.NewReader(value))
	d.UseNumber()
	if d.Decode(&parsed) != nil {
		return value
	}
	sorted, err := json.Marshal(parsed)
	if err != nil {
		return value
	}
	return sorted
}

// withDigest is the setting for the dashboard and the other gateways. key is that of the group,
// nil without one.
func (s setting) withDigest(key *[16]byte) setting {
	if s.sum != ([sha256.Size]byte{}) && key != nil {
		name, _ := json.Marshal(s.settingName) // strings
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte("setting\x00"))
		mac.Write(name)
		mac.Write(s.sum[:])
		s.HiddenDigest = hex.EncodeToString(mac.Sum(nil))[:digestLen]
	}
	s.sum = [sha256.Size]byte{}
	return s
}

func (n settingName) bounded() settingName {
	n.Place, n.Path = cut(n.Place), cut(n.Path)
	return n
}

// cut leaves room for the number that caddyLister.name adds. The hash keeps two long names apart.
func cut(name string) string {
	name = printable(name)
	if len(name) <= maxName {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return strings.ToValidUTF8(name[:maxName-20], "") + "… " + hex.EncodeToString(sum[:4])
}

// urlWord is a URL up to its host and port. Behind them can stand a token anywhere: in the path of
// a webhook, in the query, or after a #.
var (
	urlWord          = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://(?:\{[^{}\s]*\}|[A-Za-z0-9._:\[\]*-])+)(.*)$`)
	onlyPlaceholders = regexp.MustCompile(`^(?:/|\{[^{}\s]*\})*$`)
	// partOfURL stands in a text that has a piece of a URL without being one: a user, a query, a
	// fragment, a parameter, or any of them encoded.
	partOfURL = regexp.MustCompile(`[@?#;]|//|%[0-9A-Fa-f]{2}`)
)

// withoutCredentials keeps of each URL in a value the scheme, the host and the port. ok is false
// for a value that could have a credential elsewhere: it is hidden as a whole.
func withoutCredentials(value string) (shown string, ok bool) {
	if !strings.Contains(value, "://") {
		return value, !partOfURL.MatchString(value)
	}
	if strings.Contains(value, "@") {
		return "", false
	}
	words := strings.Fields(value)
	cutOff := false
	for i, word := range words {
		url := urlWord.FindStringSubmatch(word)
		switch {
		case url == nil && (cutOff || partOfURL.MatchString(word)): // cutOff: it can belong to the URL before it
			return "", false
		case url != nil && !onlyPlaceholders.MatchString(url[2]):
			words[i], cutOff = url[1]+"/…", true
		}
	}
	return strings.Join(words, " "), true
}

// printable replaces what is not valid UTF-8 or not visible, such as a sign that turns the
// direction of the text.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, text)
}
