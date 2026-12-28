package req

import (
	"io"
	"net/http"
	"testing"
)

func TestHTTPRequestIsAsPlanned(t *testing.T) {
	r := Request{Method: "POST", Site: "wp", Path: "/search", Query: "q=1' OR '1'='1", Body: []byte("{}"),
		Headers: map[string]string{"User-Agent": "ua"}, SrcIP: "192.0.2.1"}
	got, err := r.HTTPRequest(t.Context(), Target{BaseURL: "http://127.0.0.1:1/", Host: "wp.example"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if got.Method != "POST" || got.Host != "wp.example" || got.URL.Host != "127.0.0.1:1" || got.URL.Path != "/search" ||
		got.URL.RawQuery != r.Query || string(body) != "{}" || got.Header.Get("User-Agent") != "ua" {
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
