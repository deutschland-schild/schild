package request_ring

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// Aggregates over the ring (FEAT-04: two or more filters, a breakdown under a
// filter, visitors or latency under a filter within 48 h; FEAT-11 alert
// statistics). One scan at a time (the query lock); at most maxScannedRecords
// records are read, a larger range reads every n-th segment and scales
// (Näherungswert). Records of a sampled segment count 2^level times.

// maxScannedRecords bounds the records one aggregate scan reads.
const maxScannedRecords = 3_000_000

type scanInfo struct {
	records  int
	minRate  float64
	strided  bool
	maxLevel uint8
	covered  int64 // the ring's coverage start (ms)
}

// exact: every record of the range was read unsampled.
func (s *scanInfo) exact() bool { return s.minRate == 1 && !s.strided }

// scanRecords calls fn for every record in [from, to) with its weight. The
// caller holds the query lock.
func (r *RequestRing) scanRecords(ctx context.Context, from, to int64, fn func(x *ringRecord, w float64)) (scanInfo, error) {
	r.Flush()
	files := r.snapshot(kindSampled, from, to)
	total := 0
	info := scanInfo{minRate: 1, covered: r.coveredFrom()}
	for i := range files {
		total += files[i].count
		info.maxLevel = max(info.maxLevel, files[i].level)
	}
	stride := 1
	if total > maxScannedRecords {
		stride = (total + maxScannedRecords - 1) / maxScannedRecords
		info.strided = true
	}
	for i := range files {
		if i%stride != 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return info, err
		}
		f := &files[i]
		w := float64(uint64(1)<<f.level) * float64(stride)
		info.minRate = min(info.minRate, f.rate())
		if err := r.load(f, func(_ int, x *ringRecord) bool {
			if x.T >= from && x.T < to {
				info.records++
				fn(x, w)
			}
			return true
		}); err != nil {
			continue
		}
	}
	return info, nil
}

// dimensionKeys derives breakdown keys of records; it caches path templates of
// raw paths and ASN strings for one scan.
type dimensionKeys struct {
	tpl  map[string]string
	asn  map[uint32]string
	addr map[string]netip.Addr // ip filter values (invalid: matches nothing)
}

func newDimensionKeys() *dimensionKeys {
	return &dimensionKeys{tpl: map[string]string{}, asn: map[uint32]string{}, addr: map[string]netip.Addr{}}
}

var statusKeys = []string{"1xx", "2xx", "3xx", "4xx", "5xx"}

func statusKey(s uint16) string {
	i := int(s/100) - 1
	if i < 0 {
		i = 0
	}
	if i > 4 {
		i = 4
	}
	return statusKeys[i]
}

func (k *dimensionKeys) path(x *ringRecord) string {
	if !x.PathRaw {
		return x.Path
	}
	t, ok := k.tpl[x.Path]
	if !ok {
		t = pathtpl.Template(x.Path)
		if len(k.tpl) < 1<<16 {
			k.tpl[x.Path] = t
		}
	}
	return t
}

// key of a record in a dimension ("" none; rule is handled by the caller).
func (k *dimensionKeys) key(dim string, x *ringRecord) string {
	switch dim {
	case "path":
		return k.path(x)
	case "country":
		return x.countryCode()
	case "asn":
		return k.asnKey(x.ASN)
	case "net_class":
		return netclass.Classes[x.NetClass&15].String()
	case "ua_class":
		return pick(cm.UAClasses, x.UAClass)
	case "method":
		return reqring.Methods[x.Method]
	case "status_class":
		return statusKey(x.Status)
	case "site":
		return x.Site
	case "referrer":
		return referrerKey(x.Ref)
	case "browser":
		return pick(cm.BrowserFamilies, x.Browser)
	case "os":
		return pick(cm.OSFamilies, x.OS)
	case "device":
		return pick(cm.DeviceClasses, x.Device)
	case "bot_category":
		return pick(cm.BotCategories, x.BotCat)
	}
	return ""
}

// referrerKey is the referrer key of a record: direct when it carries no
// referrer.
func referrerKey(ref string) string {
	if ref == "" {
		return cm.ReferrerDirect
	}
	return ref
}

// asnKey is the asn key of a record ("" without ASN); the decimal string is
// cached for one scan.
func (k *dimensionKeys) asnKey(asn uint32) string {
	if asn == 0 {
		return ""
	}
	s, ok := k.asn[asn]
	if !ok {
		s = strconv.FormatUint(uint64(asn), 10)
		k.asn[asn] = s
	}
	return s
}

// userAgentKey is the user_agent key of a User-Agent: cut at maxUserAgentKey bytes on a
// UTF-8 boundary.
func userAgentKey(ua string) string {
	if len(ua) <= maxUserAgentKey {
		return ua
	}
	ua = ua[:maxUserAgentKey]
	for len(ua) > 0 && !utf8.RuneStart(ua[len(ua)-1]) {
		ua = ua[:len(ua)-1]
	}
	if len(ua) > 0 && ua[len(ua)-1] >= 0xC0 {
		ua = ua[:len(ua)-1]
	}
	return ua
}

func (k *dimensionKeys) match(fs []reqring.DimensionFilter, x *ringRecord) bool {
	for _, f := range fs {
		if !k.matchFilter(f, x) {
			return false
		}
	}
	return true
}

// matchFilter reports whether a record passes one dimension filter; the
// caller has already checked the filters before it in the set.
func (k *dimensionKeys) matchFilter(f reqring.DimensionFilter, x *ringRecord) bool {
	if f.Dim == "rule" {
		return matchRule(f.Value, x)
	}
	switch f.Dim {
	case "ip": // FEAT-11
		a, ok := k.addr[f.Value]
		if !ok {
			a, _ = netip.ParseAddr(f.Value)
			k.addr[f.Value] = a
		}
		if !a.IsValid() || x.IP != a.Unmap() {
			return false
		}
		return true
	case "user_agent": // FEAT-11; lower case, a part of the value
		if !strings.Contains(strings.ToLower(x.UA), f.Value) {
			return false
		}
		return true
	}
	return k.key(f.Dim, x) == f.Value
}

// matchRule reports whether a record carries the rule and counts as an alert.
func matchRule(rule string, x *ringRecord) bool {
	ok := false
	for i := uint8(0); i < x.NRules; i++ {
		ok = ok || x.Rules[i] == rule
	}
	return ok && x.isWAFAlert()
}
