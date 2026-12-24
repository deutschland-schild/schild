package php_form

import (
	"slices"
	"testing"
)

func TestValues(t *testing.T) {
	for _, tc := range []struct {
		raw, k string
		want   []string
	}{
		{"", "a", nil},
		{"a=1&b=2&a=3", "a", []string{"1", "3"}},
		{"a=1;b=2&c=3", "c", []string{"3"}},
		{"a=1;b=2&c=3", "a", []string{"1;b=2"}}, // ';' cuts nothing, as in PHP
		{"%61=x&a&&a=%zz&b=%zz", "a", []string{"x", "", "%zz"}},
		{"user+name=a%20b", "user name", []string{"a b"}},
		{"%61=a%20b%zz%4", "a", []string{"a b%zz%4"}}, // a bad escape stays, the good ones count
	} {
		if got := Values(tc.raw, tc.k); !slices.Equal(got, tc.want) {
			t.Errorf("Values(%q, %q) = %q, want %q", tc.raw, tc.k, got, tc.want)
		}
	}
}
