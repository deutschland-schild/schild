package internal

import (
	"bytes"
	"strings"
)

// robotsFile is one parsed robots.txt, after RFC 9309: groups of user-agent lines with
// their allow and disallow rules. Groups that name the same bot are merged, names are
// compared without case, and "*" is the group for all others. Without any group everything
// is allowed.
type robotsFile struct {
	groups map[string]*robotsGroup // lower-case product token
	anyBot *robotsGroup
}

type robotsGroup struct {
	rules []robotsRule
}

// robotsRule is one allow or disallow line. "*" matches anything, and "$" at the end the
// end of the path. The longest rule that matches wins, on equal length allow.
type robotsRule struct {
	segments      []string // the pattern split at '*'
	length        int      // of the pattern in bytes: a longer one wins
	allow         bool
	anchoredAtEnd bool // trailing '$'
}

// maxRobotsBytes is how much of a robots.txt is read. RFC 9309 asks crawlers to parse at
// least 500 KiB.
const maxRobotsBytes = 512 << 10

// parseRobots reads the first maxRobotsBytes of body.
func parseRobots(body []byte) *robotsFile {
	if len(body) > maxRobotsBytes {
		body = body[:maxRobotsBytes]
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	file := &robotsFile{groups: map[string]*robotsGroup{}}
	var groups []*robotsGroup
	inRules := false
	for len(body) > 0 {
		var line []byte
		if i := bytes.IndexAny(body, "\r\n"); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			line, body = body, nil
		}
		if i := bytes.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		before, after, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		key := strings.ToLower(string(bytes.TrimSpace(before)))
		value := string(bytes.TrimSpace(after))
		switch key {
		case "user-agent":
			if inRules {
				groups, inRules = nil, false
			}
			token := productToken(value)
			if token == "" {
				continue
			}
			if token == "*" {
				if file.anyBot == nil {
					file.anyBot = &robotsGroup{}
				}
				groups = append(groups, file.anyBot)
				continue
			}
			group := file.groups[token]
			if group == nil {
				group = &robotsGroup{}
				file.groups[token] = group
			}
			groups = append(groups, group)
		case "allow", "disallow":
			if len(groups) == 0 {
				continue // a rule before any user-agent line
			}
			inRules = true
			if value == "" {
				continue // "Disallow:" with no path allows everything
			}
			rule := newRobotsRule(value, key == "allow")
			for _, group := range groups {
				group.rules = append(group.rules, rule)
			}
		}
	}
	return file
}

// productToken takes the value of a user-agent line up to the first character that is not
// part of a product token ("Googlebot/2.1" -> "googlebot"), in lower case.
func productToken(v string) string {
	if v == "*" || strings.HasPrefix(v, "* ") {
		return "*"
	}
	n := 0
	for n < len(v) && isTokenChar(v[n]) {
		n++
	}
	return strings.Map(lowerASCII, v[:n])
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

func newRobotsRule(pattern string, allow bool) robotsRule {
	pattern = normalizePath(pattern)
	rule := robotsRule{length: len(pattern), allow: allow}
	if strings.HasSuffix(pattern, "$") {
		rule.anchoredAtEnd = true
		pattern = pattern[:len(pattern)-1]
	}
	rule.segments = strings.Split(pattern, "*")
	return rule
}

// disallowedFor takes the token in lower case and a normalized path. The bytes of the token
// save an allocation: the map lookup with string(token) makes none.
func (f *robotsFile) disallowedFor(token []byte, path string) bool {
	if path == "/robots.txt" {
		return false
	}
	group := f.groups[string(token)]
	if group == nil {
		group = f.anyBot
	}
	if group == nil {
		return false
	}
	longest, allow := -1, true
	for i := range group.rules {
		rule := &group.rules[i]
		if rule.length < longest || rule.length == longest && !rule.allow {
			continue
		}
		if rule.match(path) {
			longest, allow = rule.length, rule.allow
		}
	}
	return !allow
}

// disallowedForName is disallowedFor for tests: it takes the name and the path as they are.
func (f *robotsFile) disallowedForName(token, path string) bool {
	return f.disallowedFor([]byte(strings.Map(lowerASCII, token)), normalizePath(path))
}

// match takes a normalized path.
func (r *robotsRule) match(path string) bool {
	segments := r.segments
	if !strings.HasPrefix(path, segments[0]) {
		return false
	}
	position := len(segments[0])
	if len(segments) == 1 {
		return !r.anchoredAtEnd || position == len(path)
	}
	last := len(segments) - 1
	for _, s := range segments[1:last] {
		i := strings.Index(path[position:], s)
		if i < 0 {
			return false
		}
		position += i + len(s)
	}
	if !r.anchoredAtEnd {
		return strings.Contains(path[position:], segments[last])
	}
	return len(path)-len(segments[last]) >= position && strings.HasSuffix(path, segments[last])
}

// normalizePath percent-encodes bytes outside ASCII and writes the hex digits of %xx in
// upper case, so that patterns and paths can be compared byte by byte.
func normalizePath(s string) string {
	if !needsNormalize(s) {
		return s
	}
	return string(appendNormalized(nil, s))
}

func needsNormalize(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 || c == '%' && i+2 < len(s) && (isLowerHex(s[i+1]) || isLowerHex(s[i+2])) {
			return true
		}
	}
	return false
}

func isLowerHex(c byte) bool { return c >= 'a' && c <= 'f' }

func appendNormalized(dst []byte, s string) []byte {
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0x80:
			dst = append(dst, '%', hex[c>>4], hex[c&15])
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			dst = append(dst, '%', upperHex(s[i+1]), upperHex(s[i+2]))
			i += 2
		default:
			dst = append(dst, c)
		}
	}
	return dst
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func upperHex(c byte) byte {
	if isLowerHex(c) {
		return c - 'a' + 'A'
	}
	return c
}
