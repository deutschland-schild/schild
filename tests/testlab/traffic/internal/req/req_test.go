package req

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPRequestIsAsPlanned(t *testing.T) {
	r := Request{
		Method: "POST", Site: "wp", Path: "/search", Query: "q=1' OR '1'='1", Body: []byte("{}"),
		Headers: map[string]string{"User-Agent": "ua"}, SrcIP: "192.0.2.1",
	}
	got, err := r.HTTPRequest(t.Context(), Target{BaseURL: "http://127.0.0.1:1/", Host: "wp.example"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if got.Method != "POST" || got.Host != "wp.example" || got.URL.Host != "127.0.0.1:1" || got.URL.Path != "/search" ||
		got.URL.Query().Get("q") != "1' OR '1'='1" || string(body) != "{}" || got.Header.Get("User-Agent") != "ua" {
		t.Errorf("request differs from the plan: %+v", got)
	}
	if len(got.Header) != 1 {
		t.Errorf("headers = %v, want those of the plan only", got.Header)
	}
}

func TestHTTPRequestWithoutBodySendsNone(t *testing.T) {
	got, err := Request{Method: "GET", Path: "/"}.HTTPRequest(t.Context(), Target{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.ContentLength != 0 || (got.Body != nil && got.Body != http.NoBody) {
		t.Errorf("a request without a body has one: length %d", got.ContentLength)
	}
}

// The curated SQL injections have spaces in the query.
func TestQueryWithSpacesReachesTheServer(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { query = r.URL.Query().Get("q") }))
	defer server.Close()
	httpReq, err := Request{Method: "GET", Path: "/search", Query: "q=1 UNION SELECT x"}.HTTPRequest(t.Context(), Target{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || query != "1 UNION SELECT x" {
		t.Errorf("status %d, the server read %q", resp.StatusCode, query)
	}
}
