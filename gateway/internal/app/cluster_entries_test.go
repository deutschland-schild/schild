package app

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func sameJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatalf("%s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("got %s, want %s", got, want)
	}
}

// Every codec: what split cuts, join puts back, and a change of one entry
// touches no other.
func TestEntryCodecs(t *testing.T) {
	Parallel(t)
	// A table: rows keyed by their first columns.
	tc := tableCodec{pk: 1}
	dump := []byte(`{"columns":["id","ip"],"rows":[["al_1","203.0.113.1"],["al_2","203.0.113.2"]]}`)
	es, err := tc.split(dump)
	if err != nil || len(es) != 2 || string(es[`["al_1"]`]) != `["al_1","203.0.113.1"]` {
		t.Fatalf("table split: %v, %v", es, err)
	}
	out, err := tc.join(dump, map[string][]byte{`["al_3"]`: []byte(`["al_3","203.0.113.3"]`)}, []string{`["al_1"]`})
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"columns":["id","ip"],"rows":[["al_2","203.0.113.2"],["al_3","203.0.113.3"]]}`)
	// A row that is none of this table, or under another key, is left out.
	out, _ = tc.join(dump, map[string][]byte{`["x"]`: []byte(`["x"]`), `["y"]`: []byte(`["z","1.2.3.4"]`)}, nil)
	sameJSON(t, out, string(dump))
	// An empty table stays a table.
	out, _ = tc.join(dump, nil, []string{`["al_1"]`, `["al_2"]`})
	sameJSON(t, out, `{"columns":["id","ip"],"rows":[]}`)

	// The settings overlay: one entry per leaf.
	oc := objectCodec{depth: 8}
	ov := []byte(`{"retention":{"events_days":30,"summaries_days":100},"rules":{"crs":{"state":"detect"}}}`)
	es, _ = oc.split(ov)
	if len(es) != 3 || string(es[`["retention","events_days"]`]) != "30" || string(es[`["rules","crs","state"]`]) != `"detect"` {
		t.Fatalf("overlay split: %v", es)
	}
	out, _ = oc.join(ov, map[string][]byte{`["retention","events_days"]`: []byte("11"), `["behaviour","scenarios","path_probing","mode"]`: []byte(`"block"`)},
		[]string{`["rules","crs","state"]`})
	sameJSON(t, out, `{"retention":{"events_days":11,"summaries_days":100},"behaviour":{"scenarios":{"path_probing":{"mode":"block"}}}}`)
	if es, _ := oc.split(nil); len(es) != 0 {
		t.Errorf("no value has entries: %v", es)
	}
	out, _ = oc.join(nil, map[string][]byte{`["a","b"]`: []byte("1")}, nil)
	sameJSON(t, out, `{"a":{"b":1}}`)

	// The state of the websites: one entry per website, one per other field.
	sc := objectCodec{depth: 2}
	st := []byte(`{"entries":{"shop":{"policy":{"x":1}},"blog":{"policy":{"x":2}}},"prefix":"abc"}`)
	es, _ = sc.split(st)
	if len(es) != 3 || string(es[`["entries","shop"]`]) != `{"policy":{"x":1}}` || string(es[`["prefix"]`]) != `"abc"` {
		t.Fatalf("state split: %v", es)
	}
	out, _ = sc.join(st, map[string][]byte{`["entries","blog"]`: []byte(`{"policy":{"x":9}}`)}, []string{`["entries","shop"]`})
	sameJSON(t, out, `{"entries":{"blog":{"policy":{"x":9}}},"prefix":"abc"}`)

	// A list of things with an id.
	lc := listCodec{id: "id"}
	list := []byte(`[{"id":"a","limit":1},{"id":"b","limit":2}]`)
	es, _ = lc.split(list)
	if len(es) != 2 || string(es[`["a"]`]) != `{"id":"a","limit":1}` {
		t.Fatalf("list split: %v", es)
	}
	out, _ = lc.join(list, map[string][]byte{`["c"]`: []byte(`{"id":"c","limit":3}`), `["b"]`: []byte(`{"id":"b","limit":20}`)}, []string{`["a"]`})
	sameJSON(t, out, `[{"id":"b","limit":20},{"id":"c","limit":3}]`)
	out, _ = lc.join(nil, nil, nil)
	sameJSON(t, out, `[]`)

	// A value that is one piece.
	wc := wholeCodec{}
	es, _ = wc.split([]byte{1, 2, 3})
	if len(es) != 1 {
		t.Fatalf("whole split: %v", es)
	}
	if out, _ := wc.join([]byte{1}, map[string][]byte{"": {9}}, nil); string(out) != "\x09" {
		t.Errorf("whole join: %v", out)
	}
}

// The empty map of the website policies is one entry, `["entries"]`, and a
// map with policies is one entry per website. A node that holds policies
// keeps them when the entry of the empty map of another node arrives, and
// when that entry is removed again: neither says anything about the
// policies, which have records of their own.
func TestEmptyObjectEntryKeepsTheEntriesInside(t *testing.T) {
	Parallel(t)
	sc := objectCodec{depth: 2}
	held := []byte(`{"entries":{"shop":{"policy":{"x":1}}},"prefix":"abc"}`)
	empty := map[string][]byte{`["entries"]`: []byte(`{}`)}

	out, err := sc.join(held, empty, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, string(held))
	out, _ = sc.join(held, nil, []string{`["entries"]`})
	sameJSON(t, out, string(held))

	// In one round with a policy, in whatever order the two are put in
	// (a map is walked in no order: many times).
	for i := 0; i < 50; i++ {
		out, _ = sc.join([]byte(`{"entries":{},"prefix":"abc"}`), map[string][]byte{
			`["entries"]`:        []byte(`{}`),
			`["entries","shop"]`: []byte(`{"policy":{"x":1}}`),
		}, nil)
		sameJSON(t, out, string(held))
	}
	// The first policy of a group: it arrives, and the entry of the empty
	// map is removed.
	out, _ = sc.join([]byte(`{"entries":{},"prefix":"abc"}`), map[string][]byte{`["entries","shop"]`: []byte(`{"policy":{"x":1}}`)}, []string{`["entries"]`})
	sameJSON(t, out, string(held))

	// What stays as it was: the empty map on a node that holds none or an
	// empty one, its removal there, and a website whose policy is an empty
	// object (an entry at the depth of the cut is a value, replaced whole).
	out, _ = sc.join([]byte(`{"prefix":"abc"}`), empty, nil)
	sameJSON(t, out, `{"entries":{},"prefix":"abc"}`)
	out, _ = sc.join([]byte(`{"entries":{},"prefix":"abc"}`), nil, []string{`["entries"]`})
	sameJSON(t, out, `{"prefix":"abc"}`)
	out, _ = sc.join(held, map[string][]byte{`["entries","shop"]`: []byte(`{}`)}, nil)
	sameJSON(t, out, `{"entries":{"shop":{}},"prefix":"abc"}`)
	out, _ = sc.join(held, nil, []string{`["entries","shop"]`})
	sameJSON(t, out, `{"prefix":"abc"}`)

	// The settings overlay is cut the same way, deeper.
	oc := objectCodec{depth: 8}
	out, _ = oc.join([]byte(`{"rules":{"crs":{"state":"detect"}}}`), map[string][]byte{`["rules"]`: []byte(`{}`), `["rules","crs"]`: []byte(`{}`)}, nil)
	sameJSON(t, out, `{"rules":{"crs":{"state":"detect"}}}`)
}

// Split then join of nothing is the same set of entries, for every codec.
func TestEntryCodecsRoundTrip(t *testing.T) {
	Parallel(t)
	cases := []struct {
		c    entryCodec
		blob string
	}{
		{tableCodec{pk: 3}, `{"columns":["repository","rule","kind","note"],"rows":[["crs","942100","disabled","x"],["crs","942110","disabled","y"]]}`},
		{objectCodec{depth: 8}, `{"a":{"b":{"c":[1,2,{"d":3}]}},"e":null,"f":"x"}`},
		{objectCodec{depth: 2}, `{"entries":{"s":{"deep":{"deeper":1}}},"maintenance":{},"t":"2026-11-21T00:00:00Z"}`},
		{listCodec{id: "id"}, `[{"id":7,"rules":["1"]},{"id":8,"rules":[]}]`},
	}
	for _, c := range cases {
		before, err := c.c.split([]byte(c.blob))
		if err != nil {
			t.Fatalf("%s: %v", c.blob, err)
		}
		out, err := c.c.join([]byte(c.blob), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		after, _ := c.c.split(out)
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: entries changed by a join of nothing:\n%v\n%v", c.blob, before, after)
		}
		// And taking every entry into an empty value gives the same entries.
		fresh, err := c.c.join(emptyOf(c.c, c.blob), before, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := c.c.split(fresh)
		if !reflect.DeepEqual(before, got) {
			t.Errorf("%s: entries taken into an empty value differ:\n%v\n%v", c.blob, before, got)
		}
	}
}

func emptyOf(c entryCodec, blob string) []byte {
	if _, ok := c.(tableCodec); ok {
		var d tableDump
		_ = json.Unmarshal([]byte(blob), &d)
		d.Rows = []json.RawMessage{}
		b, _ := json.Marshal(d)
		return b
	}
	return nil
}

// The last entry of an object leaves a node as two records: the removal of
// the entry and, where the node that removed it keeps the object empty, the
// entry of the empty object. Put in with one call, in two calls and in
// either order, the node that takes them ends with the empty object.
func TestRemovalOfTheLastEntryLeavesTheEmptyObject(t *testing.T) {
	Parallel(t)
	sc := objectCodec{depth: 2}
	held := []byte(`{"entries":{"shop":{"policy":{"x":1}}},"prefix":"abc"}`)
	empty := map[string][]byte{`["entries"]`: []byte(`{}`)}
	gone := []string{`["entries","shop"]`}
	want := `{"entries":{},"prefix":"abc"}`

	// One call (a map is walked in no order: many times).
	for i := 0; i < 50; i++ {
		out, err := sc.join(held, empty, gone)
		if err != nil {
			t.Fatal(err)
		}
		sameJSON(t, out, want)
	}
	// The removal first, the empty object after it.
	out, _ := sc.join(held, nil, gone)
	sameJSON(t, out, `{"prefix":"abc"}`)
	out, _ = sc.join(out, empty, nil)
	sameJSON(t, out, want)
	// The empty object first: it says nothing while the object holds an
	// entry. The sync puts it in again with the removal (parents).
	out, _ = sc.join(held, empty, nil)
	sameJSON(t, out, string(held))
	out, _ = sc.join(out, empty, gone)
	sameJSON(t, out, want)

	// One of two entries removed: the object is not empty, its entry of the
	// empty object still says nothing.
	two := []byte(`{"entries":{"shop":{"policy":{"x":1}},"blog":{"policy":{"x":2}}},"prefix":"abc"}`)
	out, _ = sc.join(two, empty, gone)
	sameJSON(t, out, `{"entries":{"blog":{"policy":{"x":2}}},"prefix":"abc"}`)

	// The objects an entry lies in, the outermost first.
	if got := sc.parents(`["entries","shop"]`); !reflect.DeepEqual(got, []string{`["entries"]`}) {
		t.Errorf("parents of an entry of a map: %v", got)
	}
	if got := (objectCodec{depth: 8}).parents(`["rules","crs","state"]`); !reflect.DeepEqual(got, []string{`["rules"]`, `["rules","crs"]`}) {
		t.Errorf("parents of a setting: %v", got)
	}
	if got := sc.parents(`["prefix"]`); len(got) != 0 {
		t.Errorf("a field of the value itself lies in no object: %v", got)
	}
	if got := sc.parents(`not a key`); len(got) != 0 {
		t.Errorf("parents of what is no key: %v", got)
	}
}

// An entry is compared by what it says, not by its bytes: the order of its
// fields and the blanks between them do not make it another value. A
// change of a value, of a number's digits or of the order of a list does.
func TestEntriesAreComparedByWhatTheySay(t *testing.T) {
	Parallel(t)
	typed := `{"protection":{"website":"shop","scope":"site"},"hash":"x","epoch":12952599533041541748}`
	sorted := `{"epoch":12952599533041541748,"hash":"x","protection":{"scope":"site","website":"shop"}}`
	if canonSum([]byte(typed)) != canonSum([]byte(sorted)) || canonSum([]byte(typed)) != canonSum([]byte(" "+strings.ReplaceAll(typed, `,`, ` , `))) {
		t.Error("the same entry in another order of its fields reads as another value")
	}
	for _, other := range []string{
		`{"epoch":12952599533041541749,"hash":"x","protection":{"scope":"site","website":"shop"}}`,
		`{"epoch":12952599533041541748,"hash":"y","protection":{"scope":"site","website":"shop"}}`,
		`{"epoch":12952599533041541748,"hash":"x","protection":{"scope":"site"}}`,
	} {
		if canonSum([]byte(other)) == canonSum([]byte(sorted)) {
			t.Errorf("another entry reads as the same value: %s", other)
		}
	}
	if canonSum([]byte(`[1,2]`)) == canonSum([]byte(`[2,1]`)) {
		t.Error("a list in another order reads as the same value")
	}
	// What is no JSON is compared by its bytes.
	if canonSum([]byte("key a")) == canonSum([]byte("key b")) || canonSum([]byte("key a")) != canonSum([]byte("key a")) {
		t.Error("values that are no JSON are not compared by their bytes")
	}
}
