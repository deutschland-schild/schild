package for_hot_path

import (
	"hash/fnv"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

// hashUser takes a name as behaviour.CalledFromHotPath.HashUser does: neither case nor spaces
// around it make another user.
func hashUser(name string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, strings.ToLower(strings.TrimSpace(name)))
	return h.Sum64()
}

func TestLoginUserHashOfOddForms(t *testing.T) {
	for _, tc := range []struct{ name, body, user string }{
		{"semicolon in another field", "a=1;b=2&username=Alice@Example.Org&password=secret", "alice@example.org"},
		{"bad escape in another field", "a=%zz&username=alice@example.org", "alice@example.org"},
		// PHP takes the last of two: the attempt is on victim, not on decoy.
		{"field sent twice", "log=decoy&log=victim&pwd=x", "victim"},
		{"second field name", "pwd=x&log=victim", "victim"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/login", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			got, ok := loginUserHash(r, func() (io.Reader, error) { return strings.NewReader(tc.body), nil }, []string{"username", "log"}, hashUser)
			if !ok {
				t.Fatal("no user name found")
			}
			if want := hashUser(tc.user); got != want {
				t.Fatalf("got %x, want the hash of %q (%x)", got, tc.user, want)
			}
		})
	}
}
