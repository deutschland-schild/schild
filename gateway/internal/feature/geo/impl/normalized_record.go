package impl

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/oschwald/maxminddb-golang/v2"
)

// normalizedRecord is what a downloaded database knows of an address, the same for every
// provider. contract/geo says how the fields map (geo.Map), but works on map[string]any.
// That allocates too much for every request, so the usual way is typed:
//
//   - the record is decoded into a maxmindRecord or an ipinfoRecord and normalized
//   - a record that does not fit the types goes through geo.Map
//
// The tests compare both ways, on the vectors of the contract and on random records.
type normalizedRecord struct {
	country  string
	asn      int64 // 0: absent
	asName   string
	asDomain string
	carrier  string
	present  uint8 // flags the database has
	set      uint8 // flags that are true
}

// maxmindRecord covers the databases Country, City, ASN, ISP, Anonymous-IP,
// Connection-Type and Enterprise. A pointer is nil when the field is absent, where
// geo.Map tells that from an empty one.
type maxmindRecord struct {
	Country           countryRecord `maxminddb:"country"`
	RegisteredCountry countryRecord `maxminddb:"registered_country"`
	ASN               *int64        `maxminddb:"autonomous_system_number"`
	ASOrg             string        `maxminddb:"autonomous_system_organization"` // absent and "" map alike
	maxmindTraits
	Traits maxmindTraits `maxminddb:"traits"`
}

type maxmindTraits struct {
	IsAnonymousVPN     *bool   `maxminddb:"is_anonymous_vpn"`
	IsPublicProxy      *bool   `maxminddb:"is_public_proxy"`
	IsResidentialProxy *bool   `maxminddb:"is_residential_proxy"`
	IsTorExitNode      *bool   `maxminddb:"is_tor_exit_node"`
	IsHostingProvider  *bool   `maxminddb:"is_hosting_provider"`
	ConnectionType     *string `maxminddb:"connection_type"`
	MobileNetworkCode  any     `maxminddb:"mobile_network_code"`
	ISP                *string `maxminddb:"isp"`
}

type countryRecord struct {
	ISOCode *string `maxminddb:"iso_code"`
}

// ipinfoRecord covers IPinfo Lite and the paid databases.
type ipinfoRecord struct {
	CountryCode *string `maxminddb:"country_code"`
	ASN         string  `maxminddb:"asn"`       // absent and "" map alike
	ASName      string  `maxminddb:"as_name"`   // absent and "" map alike
	ASDomain    string  `maxminddb:"as_domain"` // absent and "" map alike
	IsVPN       *bool   `maxminddb:"is_vpn"`
	VPN         *bool   `maxminddb:"vpn"`
	IsProxy     *bool   `maxminddb:"is_proxy"`
	Proxy       *bool   `maxminddb:"proxy"`
	IsTor       *bool   `maxminddb:"is_tor"`
	Tor         *bool   `maxminddb:"tor"`
	IsHosting   *bool   `maxminddb:"is_hosting"`
	Hosting     *bool   `maxminddb:"hosting"`
	IsMobile    *bool   `maxminddb:"is_mobile"`
	CarrierName *string `maxminddb:"carrier_name"`
	Carrier     struct {
		Name *string `maxminddb:"name"`
	} `maxminddb:"carrier"`
}

// The flags of a normalizedRecord. The first one that is set gives the net class.
const (
	flagTor = 1 << iota
	flagVPN
	flagProxy
	flagMobile
	flagHosting
)

var flagFields = []struct {
	bit   uint8
	field string
	class string
}{{flagTor, "is_tor", "tor"}, {flagVPN, "is_vpn", "vpn"}, {flagProxy, "is_proxy", "proxy"}, {flagMobile, "is_mobile", "mobile"}, {flagHosting, "is_hosting", "hosting"}}

// largestEventASN is the largest an event may carry (asn in common.schema.json).
const largestEventASN = 16777215

// lookupRecord reports false when nothing usable is known of the address.
func lookupRecord(provider string, readers []*maxminddb.Reader, ip netip.Addr) (normalizedRecord, bool) {
	n, mapped, ok := lookupTypedRecord(provider, readers, ip)
	if ok {
		return n, mapped
	}
	r, err := lookupGenericRecord(provider, readers, ip)
	if err != nil {
		return normalizedRecord{}, false
	}
	return normalizeContractRecord(r), true
}

// lookupTypedRecord asks the last database first: earlier ones overwrite what they have,
// so the first that has a field wins. ok is false when a record does not fit the types.
func lookupTypedRecord(provider string, readers []*maxminddb.Reader, ip netip.Addr) (n normalizedRecord, mapped bool, ok bool) {
	switch provider {
	case cgeo.IPInfo:
		var r ipinfoRecord
		for i := len(readers) - 1; i >= 0; i-- {
			if err := readers[i].Lookup(ip).Decode(&r); err != nil {
				return n, false, false
			}
		}
		n, mapped = r.normalize()
		return n, mapped, true
	case cgeo.MaxMind:
		var r maxmindRecord
		for i := len(readers) - 1; i >= 0; i-- {
			if err := readers[i].Lookup(ip).Decode(&r); err != nil {
				return n, false, false
			}
		}
		n, mapped = r.normalize()
		return n, mapped, true
	}
	return n, false, false
}

// lookupGenericRecord merges the records of all databases and maps them with geo.Map.
func lookupGenericRecord(provider string, readers []*maxminddb.Reader, ip netip.Addr) (cgeo.Record, error) {
	merged := map[string]any{}
	for _, rd := range readers {
		var m map[string]any
		if err := rd.Lookup(ip).Decode(&m); err != nil {
			return cgeo.Record{}, err
		}
		mergeMissingFields(merged, m)
	}
	return cgeo.Map(provider, merged)
}

func normalizeContractRecord(r cgeo.Record) normalizedRecord {
	n := normalizedRecord{country: r.Country, asName: r.ASName, asDomain: r.ASDomain, carrier: r.Carrier}
	if r.ASN != nil {
		n.asn = *r.ASN
	}
	n.setFlag(flagTor, r.IsTor)
	n.setFlag(flagVPN, r.IsVPN)
	n.setFlag(flagProxy, r.IsProxy)
	n.setFlag(flagMobile, r.IsMobile)
	n.setFlag(flagHosting, r.IsHosting)
	return n
}

func (r *maxmindRecord) normalize() (normalizedRecord, bool) {
	var n normalizedRecord
	var ok bool
	if n.country, ok = firstCountryCode(r.Country.ISOCode, r.RegisteredCountry.ISOCode); !ok {
		return n, false
	}
	if r.ASN != nil {
		a := *r.ASN
		if a < 0 || a > cgeo.MaxASN {
			return n, false
		}
		n.asn = a
	}
	n.asName = firstSafeName(&r.ASOrg)
	t, tt := &r.maxmindTraits, &r.Traits
	n.setFlag(flagVPN, t.IsAnonymousVPN, tt.IsAnonymousVPN)
	n.setFlag(flagProxy, t.IsPublicProxy, tt.IsPublicProxy, t.IsResidentialProxy, tt.IsResidentialProxy)
	n.setFlag(flagTor, t.IsTorExitNode, tt.IsTorExitNode)
	n.setFlag(flagHosting, t.IsHostingProvider, tt.IsHostingProvider)
	ct := t.ConnectionType
	if ct == nil {
		ct = tt.ConnectionType
	}
	if ct != nil {
		m := *ct == "Cellular"
		n.setFlag(flagMobile, &m)
	}
	if t.MobileNetworkCode != nil || tt.MobileNetworkCode != nil {
		n.carrier = firstSafeName(t.ISP, tt.ISP)
	}
	return n, true
}

func (r *ipinfoRecord) normalize() (normalizedRecord, bool) {
	var n normalizedRecord
	var ok bool
	if n.country, ok = firstCountryCode(r.CountryCode); !ok {
		return n, false
	}
	if r.ASN != "" {
		s := r.ASN
		if len(s) < 3 || len(s) > 12 || s[0] != 'A' || s[1] != 'S' {
			return n, false
		}
		for i := 2; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return n, false
			}
		}
		a, err := strconv.ParseInt(s[2:], 10, 64)
		if err != nil || a > cgeo.MaxASN {
			return n, false
		}
		n.asn = a
	}
	n.asName = firstSafeName(&r.ASName)
	if isDomainName(r.ASDomain) {
		n.asDomain = r.ASDomain
	}
	n.setFlag(flagVPN, r.IsVPN, r.VPN)
	n.setFlag(flagProxy, r.IsProxy, r.Proxy)
	n.setFlag(flagTor, r.IsTor, r.Tor)
	n.setFlag(flagHosting, r.IsHosting, r.Hosting)
	n.setFlag(flagMobile, r.IsMobile)
	n.carrier = firstSafeName(r.CarrierName, r.Carrier.Name)
	return n, true
}

func (n *normalizedRecord) setFlag(bit uint8, vs ...*bool) {
	for _, v := range vs {
		if v != nil {
			n.present |= bit
			if *v {
				n.set |= bit
			}
		}
	}
}

func (n normalizedRecord) netClass() string {
	for _, f := range flagFields {
		if n.set&f.bit != 0 {
			return f.class
		}
	}
	return ""
}

func (n normalizedRecord) contractRecord() cgeo.Record {
	r := cgeo.Record{Country: n.country, ASName: n.asName, ASDomain: n.asDomain, Carrier: n.carrier}
	if n.asn > 0 {
		a := n.asn
		r.ASN = &a
	}
	for _, f := range []struct {
		bit uint8
		dst **bool
	}{{flagTor, &r.IsTor}, {flagVPN, &r.IsVPN}, {flagProxy, &r.IsProxy}, {flagMobile, &r.IsMobile}, {flagHosting, &r.IsHosting}} {
		if n.present&f.bit != 0 {
			b := n.set&f.bit != 0
			*f.dst = &b
		}
	}
	if c := n.netClass(); c != "" {
		r.NetClass = &c
	}
	return r
}

// geoInfoFromRecord takes the net class from the flags of the database, else from
// guessNetClass.
func geoInfoFromRecord(addr netip.Addr, n normalizedRecord, mapped bool) modules.GeoInfo {
	info := modules.UnknownGeo
	if mapped {
		info.Country = n.country
		if n.asn > 0 && n.asn <= largestEventASN {
			info.ASN = uint32(n.asn)
		}
		info.ASOrg = n.asName
		if c := n.netClass(); c != "" {
			info.NetClass = c
		}
	}
	if len(info.Country) != 2 {
		info.Country = cgeo.UnknownCountry
	}
	if info.NetClass == "unknown" {
		info.NetClass = guessNetClass(addr, info.ASOrg)
	}
	return info
}

// optionalFieldsOf lists what only paid databases know. MaxMind says it with the type of
// the database; the rest is seen in its first networks.
func optionalFieldsOf(provider string, readers []*maxminddb.Reader) []string {
	const probe = 20000
	var present uint8
	carrier := false
	for _, r := range readers {
		t := strings.ToLower(r.Metadata.DatabaseType)
		if provider == cgeo.MaxMind {
			if strings.Contains(t, "anonymous-ip") {
				present |= flagVPN | flagProxy | flagTor | flagHosting
			}
			if strings.Contains(t, "connection-type") || strings.Contains(t, "enterprise") {
				present |= flagMobile
			}
		}
		i := 0
		for res := range r.Networks() {
			if i++; i > probe {
				break
			}
			var n normalizedRecord
			var ok bool
			switch provider {
			case cgeo.IPInfo:
				var rec ipinfoRecord
				if err := res.Decode(&rec); err != nil {
					continue
				}
				n, ok = rec.normalize()
			case cgeo.MaxMind:
				var rec maxmindRecord
				if err := res.Decode(&rec); err != nil {
					continue
				}
				n, ok = rec.normalize()
			}
			if ok {
				present |= n.present
				carrier = carrier || n.carrier != ""
			}
		}
	}
	var out []string
	for _, f := range cgeo.OptionalFields {
		switch f {
		case "carrier":
			if carrier {
				out = append(out, f)
			}
		default:
			for _, ff := range flagFields {
				if ff.field == f && present&ff.bit != 0 {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// mergeMissingFields adds the fields of src that dst does not have, in nested objects too.
func mergeMissingFields(dst, src map[string]any) {
	for k, v := range src {
		cur, ok := dst[k]
		if !ok {
			dst[k] = v
			continue
		}
		cm, ok1 := cur.(map[string]any)
		sm, ok2 := v.(map[string]any)
		if ok1 && ok2 {
			mergeMissingFields(cm, sm)
		}
	}
}

// addressInDatabase: the databases know an IPv4-mapped address as IPv4, and no zones.
func addressInDatabase(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func firstCountryCode(vs ...*string) (string, bool) {
	for _, v := range vs {
		if v == nil {
			continue
		}
		s := *v
		if len(s) != 2 || !isAlpha(s[0]) || !isAlpha(s[1]) {
			return "", false
		}
		return strings.ToUpper(s), true
	}
	return cgeo.UnknownCountry, true
}

func isAlpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

// firstSafeName drops a name that is too long, no valid UTF-8 or has control characters,
// as geo.Map does.
func firstSafeName(vs ...*string) string {
	for _, v := range vs {
		if v == nil {
			continue
		}
		s := *v
		if len(s) > cgeo.MaxNameBytes || !utf8.ValidString(s) {
			return ""
		}
		for _, r := range s {
			if r < 0x20 || r >= 0x7f && r <= 0x9f {
				return ""
			}
		}
		return s
	}
	return ""
}

func isDomainName(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
