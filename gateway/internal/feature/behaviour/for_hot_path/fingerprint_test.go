package for_hot_path

import "testing"

func TestValidJA4(t *testing.T) {
	if !validJA4("t13d1516h2_8daaf6152771_e5627efa2ab1") {
		t.Fatal("JA4 of the FoxIO example rejected")
	}
	if validJA4("t13d1516h2_8daaf6152771_e5627efa2ab1_extra") || validJA4("") {
		t.Fatal("JA4+ or empty accepted")
	}
}

func TestHeaderFingerprintAndInconsistency(t *testing.T) {
	chrome := map[string][]string{"Accept": {"text/html"}, "Accept-Language": {"de-DE,de;q=0.9"}, "Accept-Encoding": {"gzip, br"},
		"Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"document"}, "Sec-Ch-Ua": {`"Chromium";v="129"`}}
	a := headerFingerprint("HTTP/1.1", chrome)
	withCookie := map[string][]string{"Cookie": {"a=b"}, "X-Forwarded-For": {"198.51.100.7"}}
	for k, v := range chrome {
		withCookie[k] = v
	}
	if headerFingerprint("HTTP/1.1", withCookie) != a {
		t.Fatal("cookie or forwarding headers change the fingerprint")
	}
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
	if inconsistent(ua, chrome, true) {
		t.Fatal("consistent Chrome flagged")
	}
	if !inconsistent(ua, map[string][]string{"Accept": {"*/*"}}, true) {
		t.Fatal("Chrome without Accept-Language and Sec-Fetch not flagged")
	}
	if !inconsistent("Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", chrome, true) {
		t.Fatal("Firefox with Chromium client hints not flagged")
	}
	if inconsistent("curl/8.7.1", map[string][]string{}, true) {
		t.Fatal("tools say what they are")
	}
}
