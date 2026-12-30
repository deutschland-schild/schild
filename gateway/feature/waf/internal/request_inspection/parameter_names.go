package request_inspection

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var multipartName = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*\bname="([^"\r\n]{1,64})"`)

// parameterNames returns query and body parameter names for the request shape
// (names only, never values).
func parameterNames(r *http.Request, body func() (io.Reader, error)) []string {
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
	rd, err := body()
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
