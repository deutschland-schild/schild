package interstitial_page

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The browser runs the script only when its hash is the one of the policy of the page.
func TestScriptOfThePageMayRun(t *testing.T) {
	for _, underAttack := range []bool{false, true} {
		w := httptest.NewRecorder()
		WriteInterstitialPage(w, httptest.NewRequest("GET", "/", nil), InterstitialPage{SiteName: "example.org", UnderAttack: underAttack})
		script := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(w.Body.String())
		if len(script) < 2 {
			t.Fatal("no script in the page")
		}
		sum := sha256.Sum256([]byte(script[1]))
		if hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; hash != scriptCSPHash {
			t.Errorf("under attack %v: the script has the hash %s, want %s", underAttack, hash, scriptCSPHash)
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, scriptCSPHash) {
			t.Errorf("under attack %v: the policy %q lacks the hash", underAttack, csp)
		}
	}
}
