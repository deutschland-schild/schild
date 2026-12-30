// Package php_form reads the fields of a query or a urlencoded form as PHP does.
package php_form

import "strings"

// Values returns every value of the parameter k in a query string or a
// urlencoded form, in order. Parameters are cut at '&' only, as PHP and the
// WAF do, and a bad escape stays as it stands: url.ParseQuery refuses the
// whole string for one ';' or one bad escape anywhere in it, which let an
// unrelated parameter switch the match off.
func Values(raw, k string) []string {
	var out []string
	for raw != "" {
		var part string
		part, raw, _ = strings.Cut(raw, "&")
		if part == "" {
			continue
		}
		rk, rv, _ := strings.Cut(part, "=")
		if Unescape(rk) != k {
			continue
		}
		out = append(out, Unescape(rv))
	}
	return out
}

// Unescape decodes as PHP does: '+' is a space, "%XX" a byte, and a '%'
// without two hex digits stays as it stands (url.QueryUnescape refuses the
// whole string for it, and "%61ction=x%zz" would be no action).
func Unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			c = ' '
		case c == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0:
			c = byte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		}
		b = append(b, c)
	}
	return string(b)
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
