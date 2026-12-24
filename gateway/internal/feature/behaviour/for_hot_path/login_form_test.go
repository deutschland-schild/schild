package for_hot_path

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
)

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
			got, ok := loginUserHash(r, func() (io.Reader, error) { return strings.NewReader(tc.body), nil }, []string{"username", "log"}, behaviour_engine.HashUser)
			if !ok {
				t.Fatal("no user name found")
			}
			if want := behaviour_engine.HashUser(tc.user); got != want {
				t.Fatalf("got %x, want the hash of %q (%x)", got, tc.user, want)
			}
		})
	}
}
