package command_line

import (
	"flag"
	"reflect"
	"testing"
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
		// account is what the audit entry names.
		account string
	}{
		{map[string]string{"SUDO_USER": "deploy", "USER": "root"}, "deploy"},
		{map[string]string{"USER": "martin"}, "martin"},
		{map[string]string{"USER": "Not Valid"}, "Not Valid"},
		{map[string]string{}, "root"},
	} {
		got := HostAccount(env(c.env), cur)
		if got != c.account {
			t.Errorf("%v: account %q, want %q", c.env, got, c.account)
		}
	}
}
