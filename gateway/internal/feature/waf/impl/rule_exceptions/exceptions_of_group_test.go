//go:build !release

package rule_exceptions

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// The codec of the grants: one entry per rule of an exception, and only a
// grant under its own key is put in.
func TestExceptionCodec(t *testing.T) {
	split, join := clusterimpl.NamedCodec(waf.NameExceptionGrant)
	a, b := testGrant("/a", "941100", "2026-12-14T10:00:00Z"), testGrant("/a", "942100", "2026-12-14T10:00:00Z")
	blob, _ := json.Marshal([]contractapi.ExceptionGrant{a, b})
	entries, err := split(blob)
	ka, kb := contractapi.GrantEntryKey(a.Key, a.Rule), contractapi.GrantEntryKey(b.Key, b.Rule)
	if err != nil || len(entries) != 2 || entries[ka] == nil || entries[kb] == nil {
		t.Fatalf("split: %v %v", err, entries)
	}
	if ka != fmt.Sprintf(`["%s","941100"]`, a.Key) {
		t.Fatalf("the key of an entry is %s", ka)
	}
	other := testGrant("/b", "941100", "2026-12-14T10:00:00Z")
	ko := contractapi.GrantEntryKey(other.Key, other.Rule)
	rawOther, _ := json.Marshal(other)
	bad := other
	bad.Key = a.Key // a grant under the key of another value
	rawBad, _ := json.Marshal(bad)
	next, err := join(blob, map[string][]byte{
		ko:                               rawOther,
		ka:                               rawOther, // under the key of another entry
		"":                               blob,     // the whole value as one piece, as a build that does not know the thing shares it
		`l["x"]`:                         []byte(`{"id":"x"}`),
		`["` + a.Key + `","941100","x"]`: rawOther,
		contractapi.GrantEntryKey(bad.Key, bad.Rule): rawBad,
	}, []string{kb, "", `[1900000]`})
	if err != nil {
		t.Fatal(err)
	}
	var got []contractapi.ExceptionGrant
	if err := json.Unmarshal(next, &got); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range got {
		names = append(names, g.Path+":"+g.Rule)
	}
	if strings.Join(names, " ") != "/a:941100 /b:941100" {
		t.Fatalf("join put in %v", names)
	}
	if _, err := split([]byte(`[{"id":1900000,"path":"/a","rule":"941100"}]`)); err == nil {
		t.Fatal("a list of the earlier build was read as grants")
	}
	if e, err := split(nil); err != nil || len(e) != 0 {
		t.Fatalf("no value: %v %v", e, err)
	}
}
