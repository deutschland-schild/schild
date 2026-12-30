package internal

import (
	"strings"
	"testing"
)

// Which values of an entry are the same value depends on who reads the
// entry. What the gateway cuts out of JSON it owns is compared by what it
// says. A key, and a value of another owner in one piece, are compared by
// their bytes: 32 bytes that happen to read as JSON are not the same key as
// 32 other bytes that read as the same JSON.
func TestOpaqueEntriesAreComparedByTheirBytes(t *testing.T) {
	t.Parallel()
	keyA, keyB := strings.Repeat(" ", 31)+"1", "1"+strings.Repeat(" ", 31)
	if canonSum([]byte(keyA)) != canonSum([]byte(keyB)) {
		t.Fatal("the two keys are meant to read as the same JSON")
	}
	whole := sharedThing{codec: wholeCodec{}}
	generic := sharedThing{codec: autoCodec{}}
	for _, c := range []struct {
		name  string
		thing sharedThing
		entry string
		a, b  string
		same  bool
	}{
		{"a key", whole, "", keyA, keyB, false},
		{"a key and itself", whole, "", keyA, keyA, true},
		{"a value in one piece", generic, "", ` "text"`, `"text" `, false},
		{"a list without ids in one piece", generic, "", `[{"b":1,"a":2}]`, `[{"a":2,"b":1}]`, false},
		{"a value in one piece and itself", generic, "", `[1, 2]`, `[1, 2]`, true},
		{"a field of an object", generic, `o["a"]`, `{"z":1,"b":2}`, `{"b":2,"z":1}`, true},
		{"an item of a list", generic, `l["x"]`, `{"id":"x","n":1}`, `{"n":1, "id":"x"}`, true},
		{"an item of a registered list", sharedThing{codec: listCodec{id: "id"}}, `[1]`, `{"id":1,"n":1}`, `{"n":1,"id":1}`, true},
		{"a field of a registered object", sharedThing{codec: objectCodec{depth: 2}}, `["a"]`, `{"z":1,"b":2}`, `{"b":2,"z":1}`, true},
		{"a row of a table", sharedThing{codec: tableCodec{pk: 1}}, `[1]`, `[1, "x"]`, `[1,"x"]`, true},
	} {
		if got := c.thing.same(c.entry, []byte(c.a), []byte(c.b)); got != c.same {
			t.Errorf("%s: %q and %q the same: %v, want %v", c.name, c.a, c.b, got, c.same)
		}
		// The mark follows: it says a value when, and only when, the value
		// is the same.
		if got := c.thing.marked(c.entry, c.thing.mark(c.entry, []byte(c.a)), []byte(c.b)); got != c.same {
			t.Errorf("%s: the mark of %q says %q: %v, want %v", c.name, c.a, c.b, got, c.same)
		}
	}
	// A mark of 0.1.0-alpha.15, the hash of bytes, never says an opaque
	// value of other bytes.
	if whole.marked("", sum([]byte(keyA)), []byte(keyB)) || !whole.marked("", sum([]byte(keyA)), []byte(keyA)) {
		t.Error("a mark of bytes does not say the key by its bytes")
	}
}
