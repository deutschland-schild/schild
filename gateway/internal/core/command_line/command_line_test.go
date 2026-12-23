package command_line

import (
	"flag"
	"reflect"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
)

func TestParseInterleaved(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	cfg := fs.String("config", "", "")
	mine := fs.Bool("mine", false, "")
	pos := ParseInterleaved(fs, []string{"rm", "ID", "-config", "/x.yaml", "--mine", "--", "-tail"})
	if !reflect.DeepEqual(pos, []string{"rm", "ID", "-tail"}) || *cfg != "/x.yaml" || !*mine {
		t.Fatalf("pos %q config %q mine %v", pos, *cfg, *mine)
	}
}

func TestHostUser(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cur := func() string { return "root" }
	for _, c := range []struct {
		env map[string]string
		// account is what the audit entry names, event what the event
		// takes of it: names outside the contract pattern are left out there.
		account, event string
	}{
		{map[string]string{"SUDO_USER": "deploy", "USER": "root"}, "deploy", "deploy"},
		{map[string]string{"USER": "martin"}, "martin", "martin"},
		{map[string]string{"USER": "Not Valid"}, "Not Valid", ""},
		{map[string]string{}, "root", "root"},
	} {
		got := HostAccount(env(c.env), cur)
		if got != c.account || dashboard_access.HostUser(got) != c.event {
			t.Errorf("%v: account %q (event %q), want %q (%q)", c.env, got, dashboard_access.HostUser(got), c.account, c.event)
		}
	}
}
