package database_record

import (
	"bytes"
	"encoding/json"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl/test_databases"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"
)

var sampleIP = netip.MustParseAddr("8.8.8.8")

// checkSame asserts that the hot path (typed, with fallback) gives exactly
// what contract geo.Map gives for the merged records.
func checkSame(t *testing.T, label, provider string, readers []*maxminddb.Reader) (typed, contractMaps bool) {
	t.Helper()
	_, _, typed = lookupTypedRecord(provider, readers, sampleIP)
	want, werr := lookupGenericRecord(provider, readers, sampleIP)
	contractMaps = werr == nil
	n, mapped := lookupRecord(provider, readers, sampleIP)
	if werr != nil {
		if mapped {
			t.Errorf("%s: contract rejects (%v), hot path mapped %+v", label, werr, n.contractRecord())
		}
		return
	}
	if !mapped {
		t.Errorf("%s: contract maps %+v, hot path rejects", label, want)
		return
	}
	if got := n.contractRecord(); !reflect.DeepEqual(got, want) {
		gj, _ := json.Marshal(got)
		wj, _ := json.Marshal(want)
		t.Errorf("%s:\n got  %s\n want %s", label, gj, wj)
	}
	return
}

func TestTypedMatchesContractOnVectors(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "..", "..", "contracts", "vectors", "geo-map")
	files, _ := filepath.Glob(filepath.Join(root, "*", "*.json"))
	if len(files) == 0 {
		t.Fatal("no geo-map vectors")
	}
	used := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			InputDecoded struct {
				Provider string         `json:"provider"`
				Record   map[string]any `json:"record"`
			} `json:"input_decoded"`
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&v); err != nil || v.InputDecoded.Record == nil {
			continue // not an object record (schema/malformed vectors)
		}
		p := v.InputDecoded.Provider
		if p != cgeo.IPInfo && p != cgeo.MaxMind {
			continue // dbip keeps its own unchanged path
		}
		rec, ok := toMMDB(v.InputDecoded.Record)
		if !ok {
			continue // null values cannot be stored in an MMDB file
		}
		used++
		checkSame(t, filepath.Base(f), p, []*maxminddb.Reader{singleRecordDB(t, rec.(mmdbtype.Map))})
	}
	if used < 20 {
		t.Fatalf("only %d vectors used", used)
	}
}

// TestTypedMatchesContractRandom compares both paths on random records,
// merged over up to three databases, with well and badly typed values.
func TestTypedMatchesContractRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	vals := func() mmdbtype.DataType {
		pool := []mmdbtype.DataType{
			mmdbtype.String("DE"), mmdbtype.String("de"), mmdbtype.String("DEU"), mmdbtype.String(""), mmdbtype.String("AS64496"),
			mmdbtype.String("AS0"), mmdbtype.String("64496"), mmdbtype.String("Cellular"), mmdbtype.String("Cable/DSL"),
			mmdbtype.String("Example\nOrg"), mmdbtype.String("telekom.example"), mmdbtype.String("Telekom.Example"),
			mmdbtype.Bool(true), mmdbtype.Bool(false), mmdbtype.Uint32(64496), mmdbtype.Uint32(0), mmdbtype.Uint64(1 << 40),
			mmdbtype.Int32(-1), mmdbtype.Float64(1.5), mmdbtype.Map{"iso_code": mmdbtype.String("AT")}, mmdbtype.Map{"name": mmdbtype.String("Example Mobil")},
			mmdbtype.Map{}, mmdbtype.Slice{mmdbtype.String("x")},
		}
		return pool[rnd.Intn(len(pool))]
	}
	str := func(xs ...string) func() mmdbtype.DataType {
		return func() mmdbtype.DataType { return mmdbtype.String(xs[rnd.Intn(len(xs))]) }
	}
	boolean := func() mmdbtype.DataType { return mmdbtype.Bool(rnd.Intn(2) == 0) }
	country := str("DE", "at", "US", "DEU", "")
	name := str("Example Telekom", "Example\nOrg", "", "Example Mobil")
	asnNum := func() mmdbtype.DataType {
		return []mmdbtype.DataType{mmdbtype.Uint32(64496), mmdbtype.Uint32(0), mmdbtype.Uint64(1 << 40), mmdbtype.Uint16(13335)}[rnd.Intn(4)]
	}
	gens := map[string]map[string]func() mmdbtype.DataType{
		cgeo.MaxMind: {"autonomous_system_number": asnNum, "autonomous_system_organization": name, "is_anonymous_vpn": boolean,
			"is_public_proxy": boolean, "is_residential_proxy": boolean, "is_tor_exit_node": boolean, "is_hosting_provider": boolean,
			"connection_type": str("Cellular", "Cable/DSL", "Corporate"), "mobile_network_code": str("01", "02"), "isp": name, "unrelated": name},
		cgeo.IPInfo: {"country_code": country, "asn": str("AS64496", "AS0", "", "64496", "AS4294967296", "AS13335"), "as_name": name,
			"as_domain": str("telekom.example", "Telekom.Example", ""), "is_vpn": boolean, "vpn": boolean, "is_proxy": boolean, "proxy": boolean,
			"is_tor": boolean, "tor": boolean, "is_hosting": boolean, "hosting": boolean, "is_mobile": boolean, "carrier_name": name, "unrelated": name},
	}
	traitKeys := []string{"is_anonymous_vpn", "is_public_proxy", "is_tor_exit_node", "connection_type", "mobile_network_code", "isp"}
	keyLists := map[string][]string{}
	for _, p := range []string{cgeo.MaxMind, cgeo.IPInfo} {
		var keys []string
		for k := range gens[p] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		switch p {
		case cgeo.MaxMind:
			keys = append(keys, "country", "registered_country", "traits")
		case cgeo.IPInfo:
			keys = append(keys, "carrier")
		}
		gens[p]["country"], gens[p]["registered_country"] = func() mmdbtype.DataType { return mmdbtype.Map{"iso_code": country()} }, func() mmdbtype.DataType { return mmdbtype.Map{"iso_code": country()} }
		gens[p]["carrier"] = func() mmdbtype.DataType { return mmdbtype.Map{"name": name()} }
		gens[p]["traits"] = func() mmdbtype.DataType {
			tr := mmdbtype.Map{}
			for _, tk := range traitKeys {
				if rnd.Intn(2) == 0 {
					tr[mmdbtype.String(tk)] = gens[cgeo.MaxMind][tk]()
				}
			}
			return tr
		}
		keyLists[p] = keys
	}
	for _, p := range []string{cgeo.MaxMind, cgeo.IPInfo} {
		count := map[[2]bool]int{}
		for i := 0; i < 400; i++ {
			var readers []*maxminddb.Reader
			for k := 0; k <= rnd.Intn(3); k++ {
				rec := mmdbtype.Map{}
				for _, key := range keyLists[p] {
					if rnd.Intn(3) != 0 {
						continue
					}
					rec[mmdbtype.String(key)] = gens[p][key]()
					if rnd.Intn(40) == 0 {
						rec[mmdbtype.String(key)] = vals() // any type, also for nested keys
					}
				}
				readers = append(readers, singleRecordDB(t, rec))
			}
			typed, maps := checkSame(t, p, p, readers)
			count[[2]bool{typed, maps}]++
		}
		// Every combination must occur: typed and mapped, typed and
		// rejected by the rules, fallback and mapped, fallback and rejected.
		for _, k := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
			if count[k] < 5 {
				t.Errorf("%s: case typed=%v maps=%v seen %d times (%v)", p, k[0], k[1], count[k], count)
			}
		}
		t.Logf("%s: %v", p, count)
	}
}

// TestProvidersMapToSameFields: IPinfo Lite and MaxMind GeoLite2 test
// databases give the same gateway records.
func TestProvidersMapToSameFields(t *testing.T) {
	ipi := []*maxminddb.Reader{test_databases.OpenReader(t, test_databases.IPInfoLite(t, test_databases.BuiltAt, nil))}
	mm := []*maxminddb.Reader{test_databases.OpenReader(t, test_databases.GeoLite2Country(t, test_databases.BuiltAt)), test_databases.OpenReader(t, test_databases.GeoLite2ASN(t, test_databases.BuiltAt))}
	for _, n := range test_databases.Networks {
		ip, _, _ := net.ParseCIDR(n.CIDR)
		ip[len(ip)-1] |= 7
		a, _ := netip.AddrFromSlice(ip)
		la := addressInDatabase(a)
		ni, oki := lookupRecord(cgeo.IPInfo, ipi, la)
		nm, okm := lookupRecord(cgeo.MaxMind, mm, la)
		gi, gm := geoInfoFromRecord(a, ni, oki), geoInfoFromRecord(a, nm, okm)
		want := geo.GeoInfo{Country: n.Country, ASN: n.ASN, ASOrg: n.ASOrg, NetClass: guessNetClass(a, n.ASOrg)}
		if gi != want || gm != want {
			t.Errorf("%s: ipinfo %+v maxmind %+v want %+v", n.CIDR, gi, gm, want)
		}
		for _, rs := range []struct {
			p string
			r []*maxminddb.Reader
		}{{cgeo.IPInfo, ipi}, {cgeo.MaxMind, mm}} {
			want, err := lookupGenericRecord(rs.p, rs.r, la)
			got, _ := lookupRecord(rs.p, rs.r, la)
			if err != nil || !reflect.DeepEqual(got.contractRecord(), want) {
				t.Errorf("%s %s: typed %+v contract %+v (%v)", rs.p, n.CIDR, got.contractRecord(), want, err)
			}
		}
	}
}

func TestOptionalFieldsAndNetClass(t *testing.T) {
	mm := []*maxminddb.Reader{test_databases.OpenReader(t, test_databases.GeoLite2Country(t, test_databases.BuiltAt)), test_databases.OpenReader(t, test_databases.GeoLite2ASN(t, test_databases.BuiltAt)), test_databases.OpenReader(t, test_databases.AnonymousIP(t, test_databases.BuiltAt))}
	if got := OptionalFieldsOf(cgeo.MaxMind, mm); !reflect.DeepEqual(got, []string{"is_vpn", "is_proxy", "is_tor", "is_hosting"}) {
		t.Fatalf("maxmind optional %v", got)
	}
	if got := OptionalFieldsOf(cgeo.MaxMind, mm[:2]); len(got) != 0 {
		t.Fatalf("geolite optional %v", got)
	}
	a := netip.MustParseAddr("203.0.113.9")
	n, ok := lookupRecord(cgeo.MaxMind, mm, a)
	if got := geoInfoFromRecord(a, n, ok); got.NetClass != netclass.VPN || got.Country != "NL" {
		t.Fatalf("anonymous ip: %+v", got)
	}
	ipi := []*maxminddb.Reader{test_databases.OpenReader(t, test_databases.IPInfoLite(t, test_databases.BuiltAt, mmdbtype.Map{"is_mobile": mmdbtype.Bool(true), "carrier_name": mmdbtype.String("Example Mobil")}))}
	if got := OptionalFieldsOf(cgeo.IPInfo, ipi); !reflect.DeepEqual(got, []string{"is_mobile", "carrier"}) {
		t.Fatalf("ipinfo optional %v", got)
	}
	n, ok = lookupRecord(cgeo.IPInfo, ipi, a)
	if got := geoInfoFromRecord(a, n, ok); got.NetClass != netclass.Mobile {
		t.Fatalf("ipinfo mobile: %+v", got)
	}
}

// The benchmarks of geo.Map, to compare with those of GeoDatabase.
var benchAddr = netip.MustParseAddr("198.51.100.7")

func BenchmarkLookupIPInfoLiteGenericMap(b *testing.B) {
	rs := []*maxminddb.Reader{test_databases.OpenReader(b, test_databases.IPInfoLite(b, test_databases.BuiltAt, nil))}
	ip := benchAddr
	b.ReportAllocs()
	for b.Loop() {
		r, _ := lookupGenericRecord(cgeo.IPInfo, rs, ip)
		_ = geoInfoFromRecord(benchAddr, normalizeContractRecord(r), true)
	}
}

func BenchmarkLookupMaxMindGeoLite2GenericMap(b *testing.B) {
	rs := []*maxminddb.Reader{test_databases.OpenReader(b, test_databases.GeoLite2Country(b, test_databases.BuiltAt)), test_databases.OpenReader(b, test_databases.GeoLite2ASN(b, test_databases.BuiltAt))}
	ip := benchAddr
	b.ReportAllocs()
	for b.Loop() {
		r, _ := lookupGenericRecord(cgeo.MaxMind, rs, ip)
		_ = geoInfoFromRecord(benchAddr, normalizeContractRecord(r), true)
	}
}

// toMMDB converts a decoded JSON value (numbers as json.Number) to an MMDB
// value; ok is false for what MMDB cannot hold (null, out of range numbers).
func toMMDB(v any) (mmdbtype.DataType, bool) {
	switch x := v.(type) {
	case nil:
		return nil, false
	case bool:
		return mmdbtype.Bool(x), true
	case string:
		return mmdbtype.String(x), true
	case json.Number:
		s := string(x)
		if strings.ContainsAny(s, ".eE") {
			f, err := strconv.ParseFloat(s, 64)
			return mmdbtype.Float64(f), err == nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			switch {
			case n >= 0 && n <= math.MaxUint32:
				return mmdbtype.Uint32(n), true
			case n >= 0:
				return mmdbtype.Uint64(n), true
			case n >= math.MinInt32:
				return mmdbtype.Int32(n), true
			}
			return nil, false
		}
		if n, err := strconv.ParseUint(s, 10, 64); err == nil {
			return mmdbtype.Uint64(n), true
		}
		return nil, false
	case []any:
		out := mmdbtype.Slice{}
		for _, e := range x {
			d, ok := toMMDB(e)
			if !ok {
				return nil, false
			}
			out = append(out, d)
		}
		return out, true
	case map[string]any:
		out := mmdbtype.Map{}
		for k, e := range x {
			d, ok := toMMDB(e)
			if !ok {
				return nil, false
			}
			out[mmdbtype.String(k)] = d
		}
		return out, true
	}
	return nil, false
}

// singleRecordDB holds rec for 8.8.8.0/24.
func singleRecordDB(t testing.TB, rec mmdbtype.Map) *maxminddb.Reader {
	w := test_databases.NewWriter(t, "test", test_databases.BuiltAt)
	test_databases.Insert(t, w, "8.8.8.0/24", rec)
	return test_databases.OpenReader(t, test_databases.BytesOf(t, w))
}
