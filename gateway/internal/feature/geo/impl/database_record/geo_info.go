// Package database_record says what the entry of a database means: every provider names
// its fields differently, and the caller gets the same modules.GeoInfo from all of them.
// It knows nothing of files and downloads.
package database_record

import (
	"net/netip"
	"strings"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/oschwald/maxminddb-golang/v2"
)

// bundledRecord is what DB-IP Lite knows of an address. The net class is only in the
// database for tests.
type bundledRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	ASN      uint32 `maxminddb:"autonomous_system_number"`
	ASOrg    string `maxminddb:"autonomous_system_organization"`
	NetClass string `maxminddb:"schild_net_class"`
}

// largestEventASN is the largest an event may carry (asn in common.schema.json).
const largestEventASN = 16777215

// cgnatRange is shared by the customers of a provider (RFC 6598).
var cgnatRange = netip.MustParsePrefix("100.64.0.0/10")

// netClassWords are looked for in the name of who runs the network, from top to bottom.
var netClassWords = []struct {
	class string
	words []string
}{
	{"tor", []string{"tor exit", "torservers", "tor project"}},
	{"vpn", []string{" vpn", "vpn ", "mullvad", "nordvpn", "proton ag", "expressvpn", "private internet access"}},
	{"education", []string{"university", "universitaet", "universität", "hochschule", "college", "dfn", "research and education", "school"}},
	{"government", []string{"government", "bundes", "ministry", "ministerium", "landesamt", "itzbund"}},
	{"mobile", []string{"mobile", "wireless", "cellular", "vodafone gmbh", "telefonica germany", "o2 "}},
	{"hosting", []string{"hosting", "cloud", "server", "datacenter", "data center", "amazon", "aws", "google llc", "microsoft",
		"hetzner", "ovh", "digitalocean", "linode", "akamai", "contabo", "scaleway", "ionos", "strato", "alibaba", "tencent",
		"oracle", "vultr", "leaseweb", "netcup", "m247", "choopa", "colocrossing"}},
	{"residential", []string{"telekom", "kabel", "vodafone", "comcast", "telecom", "broadband", "dsl", "fiber", "versatel", "netcologne", "1&1"}},
}

// LookupDownloaded asks the databases of IPinfo or MaxMind, in the order of the config:
// the first that has a field wins.
func LookupDownloaded(provider string, readers []*maxminddb.Reader, addr netip.Addr) modules.GeoInfo {
	record, mapped := lookupRecord(provider, readers, addressInDatabase(addr))
	return geoInfoFromRecord(addr, record, mapped)
}

// LookupBundled asks DB-IP Lite. asn is nil without a database of the networks.
func LookupBundled(country, asn *maxminddb.Reader, addr netip.Addr) modules.GeoInfo {
	info := modules.UnknownGeo
	ip := addressInDatabase(addr)
	var record bundledRecord
	if err := country.Lookup(ip).Decode(&record); err == nil {
		if record.Country.ISOCode != "" {
			info.Country = strings.ToUpper(record.Country.ISOCode)
		}
		info.City = record.City.Names["en"]
		info.ASN, info.ASOrg = record.ASN, record.ASOrg
		if record.NetClass != "" {
			info.NetClass = record.NetClass
		}
	}
	if asn != nil {
		var asnRecord bundledRecord
		if err := asn.Lookup(ip).Decode(&asnRecord); err == nil && asnRecord.ASN != 0 {
			info.ASN, info.ASOrg = asnRecord.ASN, asnRecord.ASOrg
		}
	}
	return completed(addr, info)
}

// WithoutDatabase still knows the class of addresses that stand for one.
func WithoutDatabase(addr netip.Addr) modules.GeoInfo { return completed(addr, modules.UnknownGeo) }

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
	return completed(addr, info)
}

// completed drops what an event may not carry. When the database knows no class of the
// network, it guesses one.
func completed(addr netip.Addr, info modules.GeoInfo) modules.GeoInfo {
	if info.ASN > largestEventASN {
		info.ASN = 0
	}
	if len(info.Country) != 2 {
		info.Country = cgeo.UnknownCountry
	}
	if info.NetClass == "unknown" {
		info.NetClass = guessNetClass(addr, info.ASOrg)
	}
	return info
}

// guessNetClass goes by the name of who runs the network, for databases that know no
// class. It is coarse, and "unknown" is an honest answer.
func guessNetClass(addr netip.Addr, asOrg string) string {
	if cgnatRange.Contains(addr) {
		return "cgnat"
	}
	o := " " + strings.ToLower(asOrg) + " "
	if strings.TrimSpace(o) == "" {
		return "unknown"
	}
	for _, cw := range netClassWords {
		for _, w := range cw.words {
			if strings.Contains(o, w) {
				return cw.class
			}
		}
	}
	return "unknown"
}

// addressInDatabase: the databases know an IPv4-mapped address as IPv4, and no zones.
func addressInDatabase(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }
