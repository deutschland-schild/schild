package access_page

import (
	"testing"
)

func TestReturnPath(t *testing.T) {
	for in, want := range map[string]string{
		"/wp-admin/?a=1": "/wp-admin/?a=1", "": "/", "//evil.example": "/", `/\evil.example`: "/", "https://evil.example/": "/",
		"/x\r\nSet-Cookie: a=b": "/", LoginPath: "/", "/\t/evil.example": "/", "/\t\\evil.example": "/", "/\x7f": "/",
	} {
		if got := ReturnPath(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
