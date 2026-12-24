package impl

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/lib/php_form"
)

// formHead is how much of a body is read for its form fields.
const formHead = 64 << 10

// loginForm is the body as the form PHP makes of it, for a login route
// whose meaning hangs on a body field (behaviour_engine.Form). Only two bodies are
// clear: none, and one urlencoded form that fits formHead under a single,
// well-formed Content-Type. Everything else is opaque, also a type PHP
// would not parse: which parser the backend picks for an odd header is not
// ours to guess.
func loginForm(r *http.Request, body func() (io.Reader, error)) behaviour_engine.Form {
	if body == nil {
		return behaviour_engine.Form{}
	}
	opaque := behaviour_engine.Form{Opaque: true}
	cts := r.Header.Values("Content-Type")
	if len(cts) != 1 {
		return opaque
	}
	if mt, _, err := mime.ParseMediaType(cts[0]); err != nil || mt != "application/x-www-form-urlencoded" {
		return opaque
	}
	rd, err := body()
	if err != nil || rd == nil {
		return opaque
	}
	head, err := io.ReadAll(io.LimitReader(rd, formHead+1))
	if err != nil || len(head) > formHead {
		return opaque
	}
	return behaviour_engine.Form{Fields: string(head)}
}

// loginUserHash reads the user name of a login attempt from the body the
// WAF already buffered and returns its keyed hash. Only the named fields
// are looked at (never the password field); the name is dropped right away
// and neither it nor the hash is stored (FEAT-05, concept 24).
func loginUserHash(r *http.Request, body func() (io.Reader, error), fields []string, hash func(name string) uint64) (uint64, bool) {
	if body == nil {
		return 0, false
	}
	rd, err := body()
	if err != nil || rd == nil {
		return 0, false
	}
	head, _ := io.ReadAll(io.LimitReader(rd, formHead))
	if len(head) == 0 {
		return 0, false
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var get func(string) string
	switch {
	case mt == "application/x-www-form-urlencoded":
		// Not url.ParseQuery: it refuses the whole form for one ';' or one
		// bad escape in any field, and the attempt would count for no user.
		// Of a field sent twice the last value counts, as in PHP, which
		// every preset with a name runs on (and as json.Unmarshal below does
		// for a key sent twice): "log=a&log=victim" is an attempt on victim.
		form := string(head)
		get = func(k string) string {
			if vs := php_form.Values(form, k); len(vs) > 0 {
				return vs[len(vs)-1]
			}
			return ""
		}
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(head, &obj) != nil {
			return 0, false
		}
		get = func(k string) string {
			var s string
			if raw, ok := obj[k]; ok && json.Unmarshal(raw, &s) == nil {
				return s
			}
			return ""
		}
	default:
		return 0, false
	}
	for _, f := range fields {
		if v := get(f); v != "" && len(v) <= 256 {
			return hash(v), true
		}
	}
	return 0, false
}
