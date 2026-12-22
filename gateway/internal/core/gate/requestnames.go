// Parameter names and session derivation straight from a request: the
// shape of a request (names only, never values).

package gate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/types"
)

// session derives a local, daily pseudonymous session id from address and
// user agent (local only, never sent).
func (g *Gate) session(ip netip.Addr, ua string, t time.Time) string {
	if !ip.IsValid() {
		return ""
	}
	m := hmac.New(sha256.New, g.sessionKey)
	m.Write([]byte(ip.String()))
	m.Write([]byte{0})
	m.Write([]byte(ua))
	m.Write([]byte{0})
	m.Write([]byte(t.UTC().Format("2006-01-02")))
	return "s_" + hex.EncodeToString(m.Sum(nil))[:16]
}

var multipartName = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*\bname="([^"\r\n]{1,64})"`)

// paramNames returns query and body parameter names for the request shape
// (names only, never values).
func paramNames(r *http.Request, tx types.Transaction) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n == "" || len(n) > 64 || seen[n] || len(out) >= 64 {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	if q, err := url.ParseQuery(r.URL.RawQuery); err == nil {
		for k := range q {
			add(k)
		}
	}
	rd, err := tx.RequestBodyReader()
	if err != nil || rd == nil {
		return out
	}
	head, _ := io.ReadAll(io.LimitReader(rd, 64<<10))
	if len(head) == 0 {
		return out
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case mt == "application/x-www-form-urlencoded":
		if q, err := url.ParseQuery(string(head)); err == nil {
			for k := range q {
				add(k)
			}
		}
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(head, &obj) == nil {
			for k := range obj {
				add(k)
			}
		}
	case strings.HasPrefix(mt, "multipart/"):
		for _, m := range multipartName.FindAllSubmatch(head, -1) {
			add(string(m[1]))
		}
	}
	return out
}
