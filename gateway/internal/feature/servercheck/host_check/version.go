package host_check

import (
	"regexp"
	"strings"
)

// CompareVersions compares two package or kernel versions with the dpkg
// algorithm (epoch, then upstream and revision by alternating non-digit and
// digit runs, '~' sorts before everything). It is good enough for RPM
// versions and kernel release strings as well. Result: -1, 0 or 1.
func CompareVersions(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if c := cmpPart(ea, eb); c != 0 {
		return c
	}
	return cmpPart(ra, rb)
}

func splitEpoch(v string) (string, string) {
	if i := strings.IndexByte(v, ':'); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
		return v[:i], v[i+1:]
	}
	return "0", v
}

func order(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// cmpPart compares two version fragments run by run: non-digit runs by
// letter order, digit runs numerically (leading zeros ignored, the longer run
// first). This is dpkg's verrevcmp, so "1.0~rc1" sorts before "1.0" and
// "1.10" after "1.9".
func cmpPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		var c int
		if i, j, c = cmpNonDigits(a, b, i, j); c != 0 {
			return c
		}
		if i, j, c = cmpDigits(a, b, i, j); c != 0 {
			return c
		}
	}
	return 0
}

// cmpNonDigits advances i and j over the next non-digit run and compares the
// runs; c is 0 when the runs are equal or both empty. A run that ends the
// string sorts before the other run, like dpkg's empty character would.
func cmpNonDigits(a, b string, i, j int) (int, int, int) {
	for nonDigitAt(a, i) || nonDigitAt(b, j) {
		ac, bc := 0, 0
		if nonDigitAt(a, i) {
			ac = order(a[i])
		}
		if nonDigitAt(b, j) {
			bc = order(b[j])
		}
		if ac != bc {
			return i, j, cmpInt(ac, bc)
		}
		if nonDigitAt(a, i) {
			i++
		}
		if nonDigitAt(b, j) {
			j++
		}
	}
	return i, j, 0
}

// cmpDigits skips leading zeros, advances i and j over the next digit run and
// compares the runs: the longer run is the larger number; equal lengths
// compare lexically, which is numeric order for equal-length digit strings.
func cmpDigits(a, b string, i, j int) (int, int, int) {
	for i < len(a) && a[i] == '0' {
		i++
	}
	for j < len(b) && b[j] == '0' {
		j++
	}
	da, db := digitsAt(a, i), digitsAt(b, j)
	i, j = i+len(da), j+len(db)
	if len(da) != len(db) {
		return i, j, cmpInt(len(da), len(db))
	}
	return i, j, strings.Compare(da, db)
}

func nonDigitAt(s string, i int) bool { return i < len(s) && !isDigit(s[i]) }

// digitsAt returns the digit run of s starting at i.
func digitsAt(s string, i int) string {
	end := i
	for end < len(s) && isDigit(s[end]) {
		end++
	}
	return s[i:end]
}

// cmpInt returns the sign of a - b.
func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

var upstreamRe = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+(?:\.[0-9]+)*)`)

// Upstream returns the leading dotted number of a version ("2:8.2.7-1~deb12u1"
// -> "8.2.7"), or "".
func Upstream(v string) string {
	m := upstreamRe.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return m[1]
}

// Cycle returns the first n dotted components of a version ("8.2.7", 2 ->
// "8.2").
func Cycle(v string, n int) string {
	parts := strings.Split(Upstream(v), ".")
	if len(parts) < n || parts[0] == "" {
		return ""
	}
	return strings.Join(parts[:n], ".")
}

var versionTokenRe = regexp.MustCompile(`^[A-Za-z0-9.+~:_-]{1,128}$`)

// cleanVersion returns v when it fits the contract's version pattern.
func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	if versionTokenRe.MatchString(v) {
		return v
	}
	return ""
}
