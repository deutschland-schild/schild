package cluster

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

var creationStart = time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

func accountRecord(t *testing.T, minute int, created time.Time) *Record {
	t.Helper()
	key := `["admin"]`
	data, err := json.Marshal(NewValue(key, fmt.Appendf(nil, `["admin","hash","admin",%d]`, created.UnixMilli()), "web-1"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &Record{Class: ClassLogins, ID: EntryID("users", key), HLC: uint64(creationStart.Add(time.Duration(minute)*time.Minute).UnixMilli()) << 16}
	rec.Data = base64.StdEncoding.EncodeToString(data)
	return rec
}

func removalRecord(minute int, removed time.Time) *Record {
	return &Record{Class: ClassLogins, ID: EntryID("users", `["admin"]`), HLC: uint64(creationStart.Add(time.Duration(minute)*time.Minute).UnixMilli()) << 16, Deleted: true, Expires: TimeText(RemovalExpires(removed))}
}

func TestOutlives(t *testing.T) {
	at := func(minute int) time.Time { return creationStart.Add(time.Duration(minute) * time.Minute) }
	first, removed, again := accountRecord(t, 5, at(-60)), removalRecord(0, at(0)), accountRecord(t, 3, at(1))
	for _, c := range []struct {
		name string
		a, b *Record
		want bool
	}{
		{"a removal against a later change", removed, first, true},
		{"a later change against the removal", first, removed, false},
		{"a new account against the removal", again, removed, true},
		{"a new account against a change of the old", again, first, true},
		{"a removal against the new account", removed, again, false},
		{"a removal at the time of the creation", removalRecord(1, at(1)), again, true},
		{"two changes of one account", accountRecord(t, 1, at(-60)), first, false},
		{"no other record", removed, removed, false},
	} {
		if got := Outlives(c.a, c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	session := *removed
	session.ID = EntryID("sessions", `["admin"]`)
	if Outlives(&session, first) || CreatedOnce(ClassLogins, "sessions") || CreatedOnce(ClassAccess, "users") {
		t.Error("the rule holds for accounts and tokens alone")
	}
}

func TestWithCreated(t *testing.T) {
	row, err := WithCreated("agent_tokens", []byte(`["id","h","read","",1000,9007199254740993,0]`), 2000)
	if err != nil {
		t.Fatal(err)
	}
	if string(row) != `["id","h","read","",2000,9007199254740993,0]` {
		t.Errorf("the row is %s", row)
	}
	if ms, ok := CreatedOfRow("agent_tokens", row); !ok || ms != 2000 {
		t.Errorf("created at %d, %v", ms, ok)
	}
	for _, bad := range []string{`{}`, `["a"]`, `["a","b","c","d","x",1,1]`, `["a","b","c","d",1.5,1,1]`} {
		if _, ok := CreatedOfRow("agent_tokens", []byte(bad)); ok {
			t.Errorf("%s has a time", bad)
		}
	}
}
