package impl

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl/access_page"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// A login form sent a byte now and then ends at formWait, not when the client
// likes: the request would hold its connection busy.
func TestLoginFormReadEnds(t *testing.T) {
	defer func(d time.Duration) { formWait = d }(formWait)
	formWait = 200 * time.Millisecond
	l := locksOfTest(&PersistentAccessLockState{Entries: map[string]*accesslock.StoredAccessProtection{
		"a": {Protection: access.Protection{Website: "a", Scope: access.ScopeSite, Password: true}, Hash: passhash.Hash("secret")}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.answerLogin(w, r, hot_path.RequestFacts{Website: "a", Client: netip.MustParseAddr("192.0.2.1"), Start: time.Now()})
	}))
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\npassword=", access_page.LoginPath)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer to a stalled form: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || time.Since(start) > 3*time.Second {
		t.Fatalf("status %d after %v", res.StatusCode, time.Since(start))
	}
}
