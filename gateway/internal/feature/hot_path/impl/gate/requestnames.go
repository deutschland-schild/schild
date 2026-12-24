// Parameter names and session derivation straight from a request: the
// shape of a request (names only, never values).

package gate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"time"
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
