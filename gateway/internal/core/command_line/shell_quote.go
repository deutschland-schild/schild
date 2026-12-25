package command_line

import (
	"regexp"
	"strings"
)

var shellSafeRe = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

// ShellQuote quotes s for a POSIX shell when it needs quoting.
func ShellQuote(s string) string {
	if shellSafeRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
