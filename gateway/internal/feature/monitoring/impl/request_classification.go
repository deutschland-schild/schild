package impl

import (
	"hash/maphash"
	"slices"
	"strings"
	"sync/atomic"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

// Classification of a request for the breakdown dimensions. Everything here
// runs on the request path: no allocation for the common case.

// userAgentCache remembers the classification of recent user agents in a small
// direct-mapped table keyed by a keyed hash of the first 512 bytes (32 KiB,
// fixed). Lock-free: one atomic word per slot holds a 40-bit tag of the hash
// and the packed classification; a race only costs a re-classification.
type userAgentCache struct {
	seed  maphash.Seed
	bots  BotCatalogue // the ids in slots are those of this catalogue
	slots [uaCacheSlots]atomic.Uint64
}

const (
	uaCacheSlots = 4096
	uaValid      = 1 << 23
)

func newUserAgentCache(b BotCatalogue) *userAgentCache {
	return &userAgentCache{seed: maphash.MakeSeed(), bots: b}
}

// packUA packs a classification into the 23 bits below uaValid. Bit 0 says
// which form: a catalogue bot keeps only its id (bits 1..16; category and
// class follow from the id), any other user agent class, browser, OS,
// device and category.
func packUA(i uaclass.Info) uint64 {
	if i.ID != 0 {
		return 1 | uint64(i.ID)<<1
	}
	return uint64(i.Class)<<1 | uint64(i.Browser)<<4 | uint64(i.OS)<<8 | uint64(i.Device)<<11 | uint64(i.Bot)<<14
}

func (c *userAgentCache) unpackUA(v uint64) uaclass.Info {
	if v&1 != 0 {
		id := uint16(v >> 1)
		return uaclass.OfBot(id, c.bots.Category(id))
	}
	return uaclass.Info{Class: int(v >> 1 & 7), Browser: int(v >> 4 & 15), OS: int(v >> 8 & 7), Device: int(v >> 11 & 7), Bot: int(v >> 14 & 15)}
}

func (c *userAgentCache) classify(ua string) uaclass.Info {
	if ua == "" {
		return uaclass.Classify(c.bots, ua)
	}
	if len(ua) > uaclass.MaxBytes {
		ua = ua[:uaclass.MaxBytes]
	}
	h := maphash.String(c.seed, ua)
	slot := &c.slots[h%uaCacheSlots]
	tag := h >> 24 << 24
	if v := slot.Load(); v&uaValid != 0 && v>>24<<24 == tag {
		return c.unpackUA(v)
	}
	info := uaclass.Classify(c.bots, ua)
	slot.Store(tag | uaValid | packUA(info))
	return info
}

func methodIndex(m string) int {
	for i, x := range reqring.Methods[:len(reqring.Methods)-1] {
		if m == x {
			return i
		}
	}
	return len(reqring.Methods) - 1
}

func netClassIndex(class netclass.Class) int {
	return slices.Index(netclass.Classes, class.OrUnknown())
}

func netClassKey(i int) string { return netclass.Classes[i].String() }

// Countries: index of an upper-case ISO code, nCountries-1 for ZZ/unknown.
const nCountries = 26*26 + 1

func countryIndex(c string) int {
	if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' || c == "ZZ" {
		return nCountries - 1
	}
	return int(c[0]-'A')*26 + int(c[1]-'A')
}

func countryCode(i int) string {
	if i >= nCountries-1 {
		return "ZZ"
	}
	return string([]byte{byte('A' + i/26), byte('A' + i%26)})
}

func statusIndex(code int) int {
	switch {
	case code < 200:
		return 0
	case code < 300:
		return 1
	case code < 400:
		return 2
	case code < 500:
		return 3
	}
	return 4
}

// referrerKey derives the ReferrerKey of a Referer header for a request to
// host; registrable returns the registrable domain of a host ("" none). The result is a substring of ref or a
// constant whenever ref is lower case (no allocation).
//
// own holds the websites of this gateway (nil: none): a Referer from a host
// of any of them is _intern too (FEAT-04 amendment 2026-10-29,
// websites.Set.OwnHost), also an IP literal website.
func referrerKey(ref, host string, registrable func(string) string, own *websiteSlots) (key, label string) {
	if ref == "" {
		return cm.ReferrerDirect, ""
	}
	i := strings.Index(ref, "://")
	if i <= 0 {
		return cm.ReferrerOther, ""
	}
	h := ref[i+3:]
	if j := strings.IndexAny(h, "/?#"); j >= 0 {
		h = h[:j]
	}
	if j := strings.LastIndexByte(h, '@'); j >= 0 {
		h = h[j+1:]
	}
	if h != "" && own.ownHost(h) {
		return cm.ReferrerIntern, ""
	}
	if strings.HasPrefix(h, "[") {
		return cm.ReferrerOther, "" // IPv6 literal
	}
	if j := strings.LastIndexByte(h, ':'); j >= 0 {
		h = h[:j]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return cm.ReferrerOther, ""
	}
	if hasUpper(h) {
		h = strings.ToLower(h) // rare: browsers send lower-case hosts
	}
	if !hostChars(h) {
		return cm.ReferrerOther, ""
	}
	if k, name, ok := cm.AIAssistantOf(h); ok {
		return k, name
	}
	if sameSite(h, host) {
		return cm.ReferrerIntern, ""
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if last == "" || last[0] < 'a' || last[0] > 'z' {
		return cm.ReferrerOther, "" // an IPv4 address or a bad label
	}
	d := registrable(h)
	if d == "" {
		return cm.ReferrerOther, ""
	}
	return d, ""
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// hostChars: lower-case letters, digits, hyphen and dots, labels not empty,
// not starting or ending with a hyphen.
func hostChars(h string) bool {
	start := 0
	for i := 0; i <= len(h); i++ {
		if i == len(h) || h[i] == '.' {
			l := h[start:i]
			if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
				return false
			}
			start = i + 1
			continue
		}
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// sameSite: the referrer host is the request host or shares its last two
// labels (www.example.org and example.org, shop.example.org).
func sameSite(ref, host string) bool {
	if host == "" {
		return false
	}
	if j := strings.LastIndexByte(host, ':'); j >= 0 && !strings.Contains(host[j:], "]") {
		host = host[:j]
	}
	if strings.EqualFold(ref, host) {
		return true
	}
	return strings.EqualFold(lastLabels(ref, 2), lastLabels(host, 2)) && strings.Count(lastLabels(ref, 2), ".") == 1
}

func lastLabels(h string, n int) string {
	h = strings.TrimSuffix(h, ".")
	for i := len(h) - 1; i >= 0; i-- {
		if h[i] == '.' {
			n--
			if n == 0 {
				return h[i+1:]
			}
		}
	}
	return h
}
