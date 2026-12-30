package internal

import "testing"

// One path of an object may be a value in one record (`["p"]` = 7) and
// entries in others (`["p","k"]` = 1), when two gateways wrote it in two
// shapes. Above the depth of the cut the entries win, in either order of
// the two calls and in one call, so every gateway that takes both records
// ends with the same value.
func TestEntriesInsideWinOverAValueThatIsNoObject(t *testing.T) {
	t.Parallel()
	p, k := `["p"]`, `["p","k"]`
	for _, depth := range []int{2, 8} {
		c := objectCodec{depth: depth}
		join := func(blob string, set map[string]string, del ...string) string {
			t.Helper()
			s := map[string][]byte{}
			for key, v := range set {
				s[key] = []byte(v)
			}
			out, err := c.join([]byte(blob), s, del)
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		}
		const want = `{"p":{"k":1}}`
		for _, value := range []string{`7`, `"text"`, `[1,2]`, `null`, `{}`} {
			if got := join(join(``, map[string]string{p: value}), map[string]string{k: `1`}); got != want {
				t.Errorf("depth %d, %s then the entry: %s", depth, value, got)
			}
			if got := join(join(``, map[string]string{k: `1`}), map[string]string{p: value}); got != want {
				t.Errorf("depth %d, the entry then %s: %s", depth, value, got)
			}
			// One call (a map is walked in no order: many times).
			for i := 0; i < 50; i++ {
				if got := join(``, map[string]string{p: value, k: `1`}); got != want {
					t.Fatalf("depth %d, %s and the entry in one call: %s", depth, value, got)
				}
			}
		}
		// The removal of one entry comes with the record of the value above
		// it (the sync looks it up): the entry next to it stays.
		if got := join(`{"p":{"a":1,"b":2}}`, map[string]string{p: `7`}, `["p","a"]`); got != `{"p":{"b":2}}` {
			t.Errorf("depth %d, one of two entries removed with the value above: %s", depth, got)
		}
		// The removal of the last entry: now the value is what the path holds.
		if got := join(`{"p":{"a":1}}`, map[string]string{p: `7`}, `["p","a"]`); got != `{"p":7}` {
			t.Errorf("depth %d, the last entry removed with the value above: %s", depth, got)
		}
		// A new entry arrives with the removal of the last one and with the
		// empty object above them: the new entry stays.
		if got := join(`{"p":{"a":1}}`, map[string]string{p: `{}`, `["p","b"]`: `2`}, `["p","a"]`); got != `{"p":{"b":2}}` {
			t.Errorf("depth %d, a new entry with the removal of the last: %s", depth, got)
		}
		// From entries to a value, record by record: the value waits until
		// the entries are gone.
		got := join(`{"p":{"a":1}}`, map[string]string{p: `7`})
		if got != `{"p":{"a":1}}` {
			t.Errorf("depth %d, a value over an entry: %s", depth, got)
		}
		if got = join(got, map[string]string{p: `7`}, `["p","a"]`); got != `{"p":7}` {
			t.Errorf("depth %d, the value after the removal of the entry: %s", depth, got)
		}
		// From a value to entries: the removal of the value leaves the entry.
		if got := join(join(`{"p":7}`, map[string]string{k: `1`}), nil, p); got != want {
			t.Errorf("depth %d, the removal of the value after the entry: %s", depth, got)
		}
	}
}

// A key below the depth of the cut names nothing: the value at the cut is
// one piece. Such a key is not set, and it is not removed either.
func TestAKeyBelowTheCutIsNeitherSetNorRemoved(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		depth int
		blob  string
		key   string
	}{
		{1, `{"p":{"k":1}}`, `["p","k"]`},
		{2, `{"entries":{"shop":{"policy":1}}}`, `["entries","shop","policy"]`},
		{2, `{"entries":{"shop":{"more":2,"policy":1}}}`, `["entries","shop","policy"]`},
	} {
		oc := objectCodec{depth: c.depth}
		if out, err := oc.join([]byte(c.blob), nil, []string{c.key}); err != nil || string(out) != c.blob {
			t.Errorf("depth %d: the removal of %s changed %s to %s (%v)", c.depth, c.key, c.blob, out, err)
		}
		if out, err := oc.join([]byte(c.blob), map[string][]byte{c.key: []byte(`9`)}, nil); err != nil || string(out) != c.blob {
			t.Errorf("depth %d: the set of %s changed %s to %s (%v)", c.depth, c.key, c.blob, out, err)
		}
	}
}
