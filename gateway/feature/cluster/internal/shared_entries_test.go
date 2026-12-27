package internal

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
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
	t.Parallel()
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
	ov := []byte(`{"storage":{"keep_events_days":30,"keep_summaries_days":100},"rules":{"crs":{"mode":"detect"}}}`)
	es, _ = oc.split(ov)
	if len(es) != 3 || string(es[`["storage","keep_events_days"]`]) != "30" || string(es[`["rules","crs","mode"]`]) != `"detect"` {
		t.Fatalf("overlay split: %v", es)
	}
	out, _ = oc.join(ov, map[string][]byte{`["storage","keep_events_days"]`: []byte("11"), `["behaviour","scenarios","path_probing","mode"]`: []byte(`"block"`)},
		[]string{`["rules","crs","mode"]`})
	sameJSON(t, out, `{"storage":{"keep_events_days":11,"keep_summaries_days":100},"behaviour":{"scenarios":{"path_probing":{"mode":"block"}}}}`)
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
	t.Parallel()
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
	out, _ = oc.join([]byte(`{"rules":{"crs":{"mode":"detect"}}}`), map[string][]byte{`["rules"]`: []byte(`{}`), `["rules","crs"]`: []byte(`{}`)}, nil)
	sameJSON(t, out, `{"rules":{"crs":{"mode":"detect"}}}`)
}

// Split then join of nothing is the same set of entries, for every codec.
func TestEntryCodecsRoundTrip(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	if got := (objectCodec{depth: 8}).parents(`["rules","crs","mode"]`); !reflect.DeepEqual(got, []string{`["rules"]`, `["rules","crs"]`}) {
		t.Errorf("parents of a setting: %v", got)
	}
	if got := sc.parents(`["prefix"]`); len(got) != 0 {
		t.Errorf("a field of the value itself lies in no object: %v", got)
	}
	if got := sc.parents(`not a key`); len(got) != 0 {
		t.Errorf("parents of what is no key: %v", got)
	}
}

// The edges of the object codec: empty values, empty objects at every
// depth, a value that changes between a field and an object, and the
// removal of the last field.
func TestObjectCodecEdges(t *testing.T) {
	t.Parallel()
	oc := objectCodec{depth: 8}
	sc := objectCodec{depth: 2}
	entries := func(c objectCodec, blob string) map[string]string {
		t.Helper()
		es, err := c.split([]byte(blob))
		if err != nil {
			t.Fatalf("%s: %v", blob, err)
		}
		out := map[string]string{}
		for k, v := range es {
			out[k] = string(v)
		}
		return out
	}
	// No value, an empty object and blanks have no entries.
	for _, blob := range []string{``, ` `, `{}`, ` {} `} {
		if es := entries(oc, blob); len(es) != 0 {
			t.Errorf("%q has entries: %v", blob, es)
		}
	}
	if _, err := oc.split([]byte(`{"a":`)); err == nil {
		t.Error("a value that is no JSON is split")
	}
	// An empty object below the root is one entry; with a field it is one
	// entry per field and none of its own. Empty lists, null and "" are
	// values.
	want := map[string]string{`["a"]`: `{}`, `["b","c"]`: `{}`, `["d"]`: `[]`, `["e"]`: `null`, `["f"]`: `""`, `["g","h"]`: `1`}
	if got := entries(oc, `{"a":{},"b":{"c":{}},"d":[],"e":null,"f":"","g":{"h":1}}`); !reflect.DeepEqual(got, want) {
		t.Errorf("split: %v, want %v", got, want)
	}
	// At the depth of the cut an object is a value, empty or not.
	want = map[string]string{`["entries","shop"]`: `{}`, `["entries","blog"]`: `{"deep":{}}`}
	if got := entries(sc, `{"entries":{"shop":{},"blog":{"deep":{}}}}`); !reflect.DeepEqual(got, want) {
		t.Errorf("split at the depth of the cut: %v, want %v", got, want)
	}

	join := func(c objectCodec, blob string, set map[string]string, del ...string) string {
		t.Helper()
		s := map[string][]byte{}
		for k, v := range set {
			s[k] = []byte(v)
		}
		out, err := c.join([]byte(blob), s, del)
		if err != nil {
			t.Fatalf("join %s: %v", blob, err)
		}
		return string(out)
	}
	// The last field of nested objects is removed: every object it leaves
	// empty goes with it, and the value is the empty object.
	sameJSON(t, []byte(join(oc, `{"rules":{"crs":{"mode":"detect"}}}`, nil, `["rules","crs","mode"]`)), `{}`)
	sameJSON(t, []byte(join(oc, `{"rules":{"crs":{"mode":"detect"}},"x":1}`, nil, `["rules","crs","mode"]`)), `{"x":1}`)
	// Only the objects it leaves empty.
	sameJSON(t, []byte(join(oc, `{"rules":{"crs":{"mode":"detect","level":2}}}`, nil, `["rules","crs","mode"]`)), `{"rules":{"crs":{"level":2}}}`)
	// A removal of what is not there changes nothing.
	sameJSON(t, []byte(join(oc, `{"a":1}`, nil, `["b"]`, `["a","b"]`, `["c","d","e"]`, `no key`)), `{"a":1}`)
	sameJSON(t, []byte(join(oc, ``, nil, `["a"]`)), `{}`)
	// The first entries of a value that is not there.
	sameJSON(t, []byte(join(sc, ``, map[string]string{`["entries","shop"]`: `{"x":1}`, `["prefix"]`: `"abc"`})), `{"entries":{"shop":{"x":1}},"prefix":"abc"}`)
	sameJSON(t, []byte(join(sc, ``, map[string]string{`["entries"]`: `{}`})), `{"entries":{}}`)
	// A field becomes an object: the entries of its fields arrive, the
	// entry of the field is removed. And back.
	sameJSON(t, []byte(join(oc, `{"a":5}`, map[string]string{`["a","b"]`: `1`}, `["a"]`)), `{"a":{"b":1}}`)
	sameJSON(t, []byte(join(oc, `{"a":{"b":1}}`, map[string]string{`["a"]`: `5`}, `["a","b"]`)), `{"a":5}`)
	// An entry below the depth of the cut, one with no key and one that is
	// no JSON are left out.
	sameJSON(t, []byte(join(sc, `{"p":1}`, map[string]string{`["entries","shop","deeper"]`: `1`, `[]`: `1`, `x`: `1`, `["q"]`: `{`})), `{"p":1}`)
	// Numbers keep their digits.
	sameJSON(t, []byte(join(sc, `{"entries":{"shop":{"epoch":12952599533041541748}}}`, map[string]string{`["prefix"]`: `"abc"`})),
		`{"entries":{"shop":{"epoch":12952599533041541748}},"prefix":"abc"}`)
	if out := join(sc, `{"entries":{"shop":{"epoch":12952599533041541748}}}`, nil); !bytes.Contains([]byte(out), []byte(`12952599533041541748`)) {
		t.Errorf("a large number lost its digits: %s", out)
	}
}

// The edges of the table codec: a table without rows, the removal of its
// last row, the first row, and dumps that are no table.
func TestTableCodecEdges(t *testing.T) {
	t.Parallel()
	tc := tableCodec{pk: 1}
	empty := []byte(`{"columns":["id","ip"],"rows":[]}`)
	if es, err := tc.split(empty); err != nil || len(es) != 0 {
		t.Errorf("a table without rows: %v, %v", es, err)
	}
	// Rows that are null, as a nil slice is written.
	if es, err := tc.split([]byte(`{"columns":["id","ip"],"rows":null}`)); err != nil || len(es) != 0 {
		t.Errorf("a table with null rows: %v, %v", es, err)
	}
	// The first row, and the last one removed again: the table stays a
	// table with its columns and a list of rows.
	out, err := tc.join(empty, map[string][]byte{`["al_1"]`: []byte(`["al_1","203.0.113.1"]`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, out, `{"columns":["id","ip"],"rows":[["al_1","203.0.113.1"]]}`)
	out, _ = tc.join(out, nil, []string{`["al_1"]`})
	if string(out) != string(empty) {
		t.Errorf("the last row removed: %s, want %s", out, empty)
	}
	// A removal of a row that is not there, and a join of nothing.
	out, _ = tc.join(empty, nil, []string{`["al_9"]`})
	if string(out) != string(empty) {
		t.Errorf("a removal from a table without rows: %s", out)
	}
	// A row set and removed in one call is gone: a removal is always taken.
	out, _ = tc.join(empty, map[string][]byte{`["al_1"]`: []byte(`["al_1","203.0.113.1"]`)}, []string{`["al_1"]`})
	if string(out) != string(empty) {
		t.Errorf("a row set and removed at once: %s", out)
	}
	// A key of several columns; numbers and strings are different keys.
	t3 := tableCodec{pk: 2}
	es, err := t3.split([]byte(`{"columns":["a","b","c"],"rows":[["x",1,"p"],["x","1","q"]]}`))
	if err != nil || len(es) != 2 || string(es[`["x",1]`]) != `["x",1,"p"]` || string(es[`["x","1"]`]) != `["x","1","q"]` {
		t.Errorf("keys of several columns: %v, %v", es, err)
	}
	// What is no table.
	if _, err := tc.split(nil); err == nil {
		t.Error("no value is split as a table")
	}
	if _, err := tc.split([]byte(`{"columns":["id"],"rows":[[]]}`)); err == nil {
		t.Error("a row without its key is split")
	}
	if _, err := tc.join([]byte(`[]`), nil, nil); err == nil {
		t.Error("a list is joined as a table")
	}
}

// The edges of the list codec: no list, the empty list, null, the removal
// of the last item, the first item, and lists that cannot be cut.
func TestListCodecEdges(t *testing.T) {
	t.Parallel()
	lc := listCodec{id: "id"}
	for _, blob := range []string{``, ` `, `[]`, `null`} {
		es, err := lc.split([]byte(blob))
		if err != nil || len(es) != 0 {
			t.Errorf("%q: %v, %v", blob, es, err)
		}
		// The first item of each.
		out, err := lc.join([]byte(blob), map[string][]byte{`["a"]`: []byte(`{"id":"a","limit":1}`)}, nil)
		if err != nil {
			t.Fatalf("%q: %v", blob, err)
		}
		sameJSON(t, out, `[{"id":"a","limit":1}]`)
		// A removal from each: the empty list, never null.
		out, _ = lc.join([]byte(blob), nil, []string{`["a"]`})
		if string(out) != `[]` {
			t.Errorf("%q after a removal: %s", blob, out)
		}
	}
	// The last item removed.
	out, _ := lc.join([]byte(`[{"id":"a","limit":1}]`), nil, []string{`["a"]`})
	if string(out) != `[]` {
		t.Errorf("the last item removed: %s", out)
	}
	// An id that is a number and one that is text are two items.
	es, err := lc.split([]byte(`[{"id":7},{"id":"7"}]`))
	if err != nil || len(es) != 2 || es[`[7]`] == nil || es[`["7"]`] == nil {
		t.Errorf("number and text as id: %v, %v", es, err)
	}
	// The order a node had stays, what is new follows sorted.
	out, _ = lc.join([]byte(`[{"id":"m"},{"id":"b"}]`), map[string][]byte{`["z"]`: []byte(`{"id":"z"}`), `["a"]`: []byte(`{"id":"a"}`), `["b"]`: []byte(`{"id":"b","x":1}`)}, nil)
	if string(out) != `[{"id":"m"},{"id":"b","x":1},{"id":"a"},{"id":"z"}]` {
		t.Errorf("order after a join: %s", out)
	}
	// An item under a key that is not its id, and one that is no object,
	// are left out.
	out, _ = lc.join([]byte(`[]`), map[string][]byte{`["a"]`: []byte(`{"id":"b"}`), `["c"]`: []byte(`7`), `["d"]`: []byte(`{"name":"d"}`)}, nil)
	if string(out) != `[]` {
		t.Errorf("items that are none: %s", out)
	}
	// What cannot be cut: an item without an id, a value that is no list.
	for _, blob := range []string{`[{"name":"x"}]`, `[7]`, `{"id":"a"}`, `"text"`} {
		if _, err := lc.split([]byte(blob)); err == nil {
			t.Errorf("%s is split as a list", blob)
		}
	}
}

// A key nobody registered is cut by its shape, and its shape changes when
// it gets its first field or item and when it loses the last one: the
// empty object and the empty list are one piece.
func TestAutoCodecEdges(t *testing.T) {
	t.Parallel()
	ac := autoCodec{}
	keys := func(blob string) string {
		t.Helper()
		es, err := ac.split([]byte(blob))
		if err != nil {
			t.Fatalf("%s: %v", blob, err)
		}
		var out []string
		for k := range es {
			out = append(out, k)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	for blob, want := range map[string]string{
		``:                        ``,
		`{}`:                      `/`,
		`[]`:                      `/`,
		`null`:                    `/`,
		`plain text`:              `/`,
		`{"a":1,"b":{}}`:          `o["a"] o["b"]`,
		`[{"id":"a"},{"id":"b"}]`: `l["a"] l["b"]`,
		`[{"id":1}]`:              `/`, // an id that is no text: one piece
		`[{"id":"a"},{"id":"a"}]`: `/`, // an id twice: one piece
		`[{"id":""}]`:             `/`,
		`[1,2]`:                   `/`,
	} {
		if got := strings.ReplaceAll(keys(blob), `/`, ``); got != strings.ReplaceAll(want, `/`, ``) {
			t.Errorf("%s is cut into %q, want %q", blob, got, want)
		}
		if es, _ := ac.split([]byte(blob)); want == `/` && string(es[""]) != blob {
			t.Errorf("%s is not one piece", blob)
		}
	}
	join := func(blob string, set map[string]string, del ...string) string {
		t.Helper()
		s := map[string][]byte{}
		for k, v := range set {
			s[k] = []byte(v)
		}
		out, err := ac.join([]byte(blob), s, del)
		if err != nil {
			t.Fatalf("join %s: %v", blob, err)
		}
		return string(out)
	}
	// The last item of a list is removed on another node: the list arrives
	// empty as one piece and the item is removed, in one call or in two.
	if out := join(`[{"id":"a"}]`, map[string]string{``: `[]`}, `l["a"]`); out != `[]` {
		t.Errorf("the last item removed, one call: %s", out)
	}
	if out := join(join(`[{"id":"a"}]`, nil, `l["a"]`), map[string]string{``: `[]`}); out != `[]` {
		t.Errorf("the last item removed, removal first: %s", out)
	}
	if out := join(join(`[{"id":"a"}]`, map[string]string{``: `[]`}), nil, `l["a"]`); out != `[]` {
		t.Errorf("the last item removed, empty list first: %s", out)
	}
	// The first item after that: it arrives, and the one piece is removed.
	if out := join(`[]`, map[string]string{`l["b"]`: `{"id":"b"}`}, ``); out != `[{"id":"b"}]` {
		t.Errorf("the first item of an empty list, one call: %s", out)
	}
	if out := join(join(`[]`, map[string]string{`l["b"]`: `{"id":"b"}`}), nil, ``); out != `[{"id":"b"}]` {
		t.Errorf("the first item of an empty list, item first: %s", out)
	}
	// The same for an object.
	if out := join(`{"a":1}`, map[string]string{``: `{}`}, `o["a"]`); out != `{}` {
		t.Errorf("the last field removed: %s", out)
	}
	if out := join(`{}`, map[string]string{`o["b"]`: `2`}, ``); out != `{"b":2}` {
		t.Errorf("the first field of an empty object: %s", out)
	}
	// A value that changes its shape replaces the entries of the old one.
	if out := join(`{"a":1}`, map[string]string{`l["x"]`: `{"id":"x"}`}, `o["a"]`); out != `[{"id":"x"}]` {
		t.Errorf("an object that becomes a list: %s", out)
	}
	// The removal of the one piece of a value that is cut says nothing.
	if out := join(`{"a":1}`, nil, ``); out != `{"a":1}` {
		t.Errorf("the removal of the one piece of an object: %s", out)
	}
	// The removal of a value that is one piece removes it.
	if out := join(`plain text`, nil, ``); out != `` {
		t.Errorf("a removed value: %q", out)
	}
}

// A value that is one piece: no value has no entry, and its removal leaves
// no value.
func TestWholeCodecEdges(t *testing.T) {
	t.Parallel()
	wc := wholeCodec{}
	if es, err := wc.split(nil); err != nil || len(es) != 0 {
		t.Errorf("no value: %v, %v", es, err)
	}
	if out, _ := wc.join([]byte("key"), nil, []string{""}); out != nil {
		t.Errorf("a removed value: %q", out)
	}
	if out, _ := wc.join([]byte("key"), nil, []string{"other"}); string(out) != "key" {
		t.Errorf("the removal of another entry: %q", out)
	}
	if out, _ := wc.join(nil, map[string][]byte{"": []byte("key")}, []string{""}); string(out) != "key" {
		t.Errorf("a value set and removed at once: %q", out)
	}
}

// An entry is compared by what it says, not by its bytes: the order of its
// fields and the blanks between them do not make it another value. A
// change of a value, of a number's digits or of the order of a list does.
func TestEntriesAreComparedByWhatTheySay(t *testing.T) {
	t.Parallel()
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
