// Package config is what an operator can set for the allowlist: the JSON of the Caddy
// module schild.allowlist and its checks. It imports nothing of the allowlist, so the
// module and the service can both use it.
package config

import (
	"fmt"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract"
)

// AllowlistConfig are the own addresses the operator writes into the config. In Caddy's
// JSON they are
//
//	apps.schild.modules.allowlist
//
// schild.yaml has no such section. Entries of the dashboard, of `schild allow` and of the
// websites lie in schild.db and count in addition. A change needs a reload.
//
// Nothing has a default: an entry says itself what it allows, and until when.
type AllowlistConfig struct {
	Entries []EntryConfig `json:"entries"`
}

// EntryConfig is one own address for every website. It has exactly one of IP, CIDR and Host.
type EntryConfig struct {
	IP      string `json:"ip,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Host    string `json:"host,omitempty"` // a DynDNS name
	Label   string `json:"label"`
	Level   string `json:"level"`   // no_block, or bypass_waf: requests are not checked at all
	Expires string `json:"expires"` // never, or a time in UTC such as 2026-11-30T00:00:00Z
}

const maxEntries = 1024

// Check refuses a list with an entry that is wrong or says too little.
func (a *AllowlistConfig) Check() error {
	if len(a.Entries) > maxEntries {
		return contract.Errf(contract.CodeConfig, "allowlist.entries: %d, and at most %d are possible", len(a.Entries), maxEntries)
	}
	for i := range a.Entries {
		if err := a.Entries[i].check(fmt.Sprintf("allowlist.entries[%d]", i)); err != nil {
			return err
		}
	}
	return nil
}

func (e *EntryConfig) check(entry string) error {
	invalid := func(key, format string, args ...any) error {
		return contract.Errf(contract.CodeConfig, entry+"."+key+": "+format, args...)
	}
	addresses := 0
	for _, a := range []struct {
		key, value string
		form       *regexp.Regexp
	}{
		{"ip", e.IP, ipForm},
		{"cidr", e.CIDR, cidrForm},
		{"host", e.Host, hostForm},
	} {
		if a.value == "" {
			continue
		}
		addresses++
		if !a.form.MatchString(a.value) {
			return invalid(a.key, "%q is no %s", a.value, a.key)
		}
	}
	if addresses != 1 {
		return contract.Errf(contract.CodeConfig, "%s needs exactly one of ip, cidr and host", entry)
	}
	if n := utf8.RuneCountInString(e.Label); n < 1 || n > 64 {
		return invalid("label", "%d characters, and it takes 1 to 64", n)
	}
	if !slices.Contains([]string{"no_block", "bypass_waf"}, e.Level) {
		return invalid("level", "%q is not no_block or bypass_waf", e.Level)
	}
	if e.Expires != "never" && !timestampForm.MatchString(e.Expires) {
		return invalid("expires", "%q is not never or a time such as 2026-11-30T00:00:00Z", e.Expires)
	}
	return nil
}

var (
	ipForm   = regexp.MustCompile(`^[0-9A-Fa-f.:]{2,45}$`)
	cidrForm = regexp.MustCompile(`^[0-9A-Fa-f.:]{2,45}/[0-9]{1,3}$`)
	hostForm = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)
	// timestampForm is timestamp in contracts/common.schema.json.
	timestampForm = regexp.MustCompile(`^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$`)
)
