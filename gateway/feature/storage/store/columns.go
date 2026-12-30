package store

import (
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
)

// How the tables of schild.db hold a time and a list of names, for everybody who reads or
// writes a row.

// Millis is a time in a column: milliseconds since 1970.
func Millis(t time.Time) int64 { return t.UnixMilli() }

// FromMillis is the time of a column. 0 is the zero time.
func FromMillis(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

// JoinList is a list of names in one column: ",a,b,". So LIKE '%,a,%' finds a name.
func JoinList(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return "," + strings.Join(xs, ",") + ","
}

// SplitList is the list of a column.
func SplitList(s string) []string {
	s = strings.Trim(s, ",")
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// joinSources is the column of a list of sources, as JoinList writes it.
func joinSources(sources []decisions.Source) string {
	texts := make([]string, len(sources))
	for i, source := range sources {
		texts[i] = source.String()
	}
	return JoinList(texts)
}

// splitSources is the list of sources of a column.
func splitSources(column string) []decisions.Source {
	texts := SplitList(column)
	sources := make([]decisions.Source, len(texts))
	for i, text := range texts {
		sources[i] = decisions.ParseSource(text)
	}
	return sources
}

// EscapeLike is a text as LIKE ... ESCAPE '\' takes it literally.
func EscapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
