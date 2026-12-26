package ingress_command

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
)

const readyCaddyfile = "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\treverse_proxy 127.0.0.1:9\n}\n"

// TestIngressValidateAdvice: `schild ingress validate` prints the lines to
// add when a site lacks the directive, and counts the stored certificates.
func TestIngressValidateAdvice(t *testing.T) {
	bad := test_commands.WriteStandalone(t, "http://shop.example.de:18080 {\n\treverse_proxy 127.0.0.1:9\n}\n")
	out := test_commands.CaptureStdout(t, func() { _ = runIngress([]string{"validate", "-config", bad, "-adapt-only"}) })
	if !strings.Contains(out, "        import schild\n      - shop.example.de\n") || !strings.Contains(out, "(schild) {") {
		t.Errorf("no advice:\n%s", out)
	}
	good := test_commands.WriteStandalone(t, readyCaddyfile)
	out = test_commands.CaptureStdout(t, func() { _ = runIngress([]string{"validate", "-config", good, "-adapt-only"}) })
	if strings.Contains(out, "add to ") || strings.Contains(out, "certificates:") {
		t.Errorf("ready Caddyfile, empty storage, -adapt-only:\n%s", out)
	}
	cert := filepath.Join(filepath.Dir(good), "data", "caddy", "certificates", "local", "shop.example.de")
	if err := os.MkdirAll(cert, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cert, "shop.example.de.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// -adapt-only never looks at the storage, with or without certificates.
	out = test_commands.CaptureStdout(t, func() { _ = runIngress([]string{"validate", "-config", good, "-adapt-only"}) })
	if strings.Contains(out, "certificates:") || !strings.Contains(out, "not checked: data directory, certificate storage") || !strings.HasSuffix(out, "result: PASS (Caddyfile)\n") || strings.Count(out, "result:") != 1 {
		t.Errorf("-adapt-only looked at the storage:\n%s", out)
	}
	out = test_commands.CaptureStdout(t, func() { _ = runIngress([]string{"validate", "-config", good}) })
	if !strings.Contains(out, "certificates: 1 in ") || !strings.HasSuffix(out, "result: PASS\n") || strings.Count(out, "result:") != 1 {
		t.Errorf("stored certificate not counted:\n%s", out)
	}
}

// TestIngressValidateStorageAccess: a certificate storage that exists but
// that the user cannot read and write (a copy of Caddy's storage that still
// belongs to caddy) keeps schild from starting. `schild ingress validate`
// refuses it with the chown command, in one stream, and never says "ok".
func TestIngressValidateStorageAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read everything")
	}
	cfg := test_commands.WriteStandalone(t, readyCaddyfile)
	root := filepath.Join(filepath.Dir(cfg), "data", "caddy")
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	readUnitSandbox = func() unitSandbox { return unitSandbox{Known: true, Strict: true} }
	pki := filepath.Join(root, "pki", "authorities", "local")
	cert := filepath.Join(root, "certificates", "local", "shop.example.de")
	for _, d := range []string{pki, cert} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(pki, "root.key")
	for _, f := range []string{key, filepath.Join(pki, "root.crt"), filepath.Join(cert, "shop.example.de.crt")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func() (string, error) {
		var err error
		out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
		return out, err
	}
	if out, err := run(); err != nil || !strings.Contains(out, "readable and writable for this user") || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("own storage: %v\n%s", err, out)
	}
	cases := []struct {
		name string
		path string
		mode os.FileMode
		back os.FileMode
		read bool // what the user cannot do: read (else: write)
	}{
		{"storage directory closed", root, 0o000, 0o700, true},
		{"storage directory read-only", root, 0o500, 0o700, false},
		{"directory inside closed", pki, 0o000, 0o700, true},
		{"key unreadable", key, 0o000, 0o600, true},
		{"key read-only", key, 0o400, 0o600, false},
	}
	const cannotRead = "schild cannot load what is in there, so it would not start or the sites would fail"
	const cannotWrite = "schild starts, but could not renew or store certificates"
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.Chmod(c.path, c.mode); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(c.path, c.back)
			out, err := run()
			if !isReported(err) {
				t.Fatalf("accepted (%v):\n%s", err, out)
			}
			verb, consequence := "cannot write ", cannotWrite
			if c.read {
				verb, consequence = "cannot read ", cannotRead
			}
			for _, want := range []string{"  REFUSE    certificate storage " + root + ": this user " + verb + c.path + " (", "sudo chown -R ", " " + root + "\n", "result: REFUSE (certificate storage); " + consequence + "\n"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			// The reason is the true one: "would not start" only where
			// schild cannot read.
			if !c.read && strings.Contains(out, "would not start") {
				t.Errorf("read-only storage, but the output says schild would not start:\n%s", out)
			}
			if strings.Count(out, "result:") != 1 {
				t.Errorf("more than one result line:\n%s", out)
			}
			for _, not := range []string{"file access: ok", "result: PASS\n", "caddy provisioning: valid"} {
				if strings.Contains(out, not) {
					t.Errorf("output has %q:\n%s", not, out)
				}
			}
			// The Caddyfile alone is still fine.
			if err := runIngress([]string{"validate", "-config", cfg, "-adapt-only"}); err != nil {
				t.Errorf("-adapt-only: %v", err)
			}
		})
	}
	// In a container the user has no name and there is no sudo, and the data directory is the volume.
	readUnitSandbox = func() unitSandbox { return unitSandbox{None: true} }
	if err := os.Chmod(root, 0o500); err != nil {
		t.Fatal(err)
	}
	out, err := run()
	_ = os.Chmod(root, 0o700)
	if want := fmt.Sprintf(": chown -R %d:%d %s (as root", os.Getuid(), os.Getgid(), filepath.Dir(root)); err == nil || !strings.Contains(out, want) {
		t.Errorf("container: %v, output lacks %q:\n%s", err, want, out)
	}
	// A storage that does not exist yet is created by schild.
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err != nil || !strings.Contains(out, "certificates: none in ") {
		t.Fatalf("no storage yet: %v\n%s", err, out)
	}
}

// TestIngressValidateUnitSandbox: file permissions are half of it under
// systemd. A log file outside the ReadWritePaths of schild.service is
// refused with the drop-in when systemctl shows the unit, and is a visible
// warning ("PASS with warnings") when the unit cannot be read.
func TestIngressValidateUnitSandbox(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the check as root ends with its own warning")
	}
	logs := filepath.Join(t.TempDir(), "my-sites")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(logs, "access.log")
	cfg := test_commands.WriteStandalone(t, "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\tlog {\n\t\toutput file "+logFile+"\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n")
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	run := func(u unitSandbox) (string, error) {
		readUnitSandbox = func() unitSandbox { return u }
		var err error
		out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
		return out, err
	}
	shipped := []string{"/var/lib/schild", "/var/log/caddy"}

	out, err := run(unitSandbox{Known: true, Strict: true, Paths: shipped})
	if !isReported(err) {
		t.Fatalf("log file outside ReadWritePaths accepted:\n%s", out)
	}
	for _, want := range []string{"  REFUSE    log file " + logFile + ": schild.service may not write to " + logs, "sudo systemctl edit schild", "ReadWritePaths=" + logs, "result: REFUSE (file access); schild would not start\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "file access: ok") {
		t.Errorf("refusal says ok:\n%s", out)
	}

	out, err = run(unitSandbox{Known: true, Strict: true, Paths: append([]string{filepath.Dir(logs)}, shipped...)})
	if err != nil || !strings.Contains(out, "is inside what schild.service may write") || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("drop-in in place: %v\n%s", err, out)
	}

	out, err = run(unitSandbox{Known: true})
	if err != nil || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("unit without ProtectSystem=strict: %v\n%s", err, out)
	}

	// No systemd (a container): no unit, nothing to warn about.
	out, err = run(unitSandbox{None: true})
	if err != nil || strings.Contains(out, "warning") || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("no systemd: %v\n%s", err, out)
	}

	out, err = run(unitSandbox{})
	if err != nil {
		t.Fatalf("unit unknown: %v\n%s", err, out)
	}
	for _, want := range []string{"  warning   log file " + logFile, "ReadWritePaths=" + logs, "result: PASS with warnings (1, see the lines above)\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "result: PASS\n") {
		t.Errorf("a warning, but a plain PASS:\n%s", out)
	}
	if !strings.Contains(out, "could not be read as this user") {
		t.Errorf("unreadable unit, other wording:\n%s", out)
	}

	// systemd runs, but there is no schild.service: say so, do not send
	// the admin to root for a unit that is not there.
	out, err = run(unitSandbox{Absent: true})
	if err != nil || !strings.Contains(out, "schild.service is not installed on this system, so its sandbox was not checked") ||
		strings.Contains(out, "could not be read") || strings.Contains(out, "Root can read") || !strings.HasSuffix(out, "result: PASS with warnings (1, see the lines above)\n") {
		t.Fatalf("unit not installed: %v\n%s", err, out)
	}
}

// TestIngressValidateDataDir: schild keeps gateway.lock and its databases
// in the data directory. A directory this user cannot write is refused
// before the swap, with the chown for the whole directory; in a container
// that one chown also covers a certificate storage inside it.
func TestIngressValidateDataDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write everywhere")
	}
	cfg := test_commands.WriteStandalone(t, readyCaddyfile)
	dir := filepath.Dir(cfg)
	data := filepath.Join(dir, "data")
	// The storage inside the data directory, as in the image.
	storage := filepath.Join(data, "caddy")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(b), "storage: "+filepath.Join(dir, "caddy"), "storage: "+storage, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(storage, 0o700); err != nil {
		t.Fatal(err)
	}
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	run := func(u unitSandbox) (string, error) {
		readUnitSandbox = func() unitSandbox { return u }
		var err error
		out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
		return out, err
	}
	container := unitSandbox{None: true}
	if out, err := run(container); err != nil || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("own data directory: %v\n%s", err, out)
	}
	if left, _ := os.ReadDir(data); len(left) != 1 {
		t.Fatalf("validate left files in the data directory: %v", left)
	}
	numeric := fmt.Sprintf("chown -R %d:%d %s (as root, in a container that mounts the volume)\n", os.Getuid(), os.Getgid(), data)

	// The storage belongs to the user, the volume root does not: what is
	// left after a chown of the storage alone.
	if err := os.Chmod(data, 0o555); err != nil {
		t.Fatal(err)
	}
	out, err := run(container)
	if !isReported(err) {
		t.Fatalf("read-only data directory accepted:\n%s", out)
	}
	for _, want := range []string{"  REFUSE    data directory " + data + ": this user cannot read and write it", numeric, "result: REFUSE (data directory); schild would not start\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "caddy provisioning") || strings.Count(out, "result:") != 1 {
		t.Errorf("refusal went on:\n%s", out)
	}
	// On a host the command has sudo and a name.
	if out, _ := run(unitSandbox{Known: true}); !strings.Contains(out, "sudo chown -R ") || !strings.Contains(out, " "+data+"\n") {
		t.Errorf("host wording:\n%s", out)
	}
	// The StateDirectory of the unit is handed over by systemd at start.
	if out, err := run(unitSandbox{Known: true, State: []string{data}}); err != nil {
		t.Errorf("StateDirectory refused: %v\n%s", err, out)
	}
	_ = os.Chmod(data, 0o755)

	// A lock file the user cannot open.
	lock := filepath.Join(data, "gateway.lock")
	if err := os.WriteFile(lock, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if out, err := run(container); err == nil || !strings.Contains(out, "cannot read and write "+lock) || !strings.Contains(out, "result: REFUSE (data directory)") {
		t.Errorf("read-only lock file: %v\n%s", err, out)
	}
	_ = os.Remove(lock)

	// A storage that is not the user's, inside the data directory: in a
	// container the chown names the data directory, as the documented copy
	// command does, so following it leaves nothing behind.
	if err := os.Chmod(storage, 0o500); err != nil {
		t.Fatal(err)
	}
	out, err = run(container)
	_ = os.Chmod(storage, 0o700)
	if err == nil || !strings.Contains(out, "REFUSE    certificate storage "+storage) || !strings.Contains(out, numeric) || strings.Contains(out, " "+storage+" (as root") {
		t.Errorf("container, storage in the data directory: %v\n%s", err, out)
	}

	// No data directory yet: fine where the user can create it.
	if err := os.RemoveAll(data); err != nil {
		t.Fatal(err)
	}
	if out, err := run(container); err != nil {
		t.Errorf("no data directory yet: %v\n%s", err, out)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	if out, err := run(container); err == nil || !strings.Contains(out, "it does not exist and this user cannot create it in ") || !strings.Contains(out, "mkdir -p "+data+" && chown -R ") {
		t.Errorf("data directory cannot be created: %v\n%s", err, out)
	}
}

// TestIngressValidateStorageLink: a certificate storage that is a symbolic
// link is checked where it points.
func TestIngressValidateStorageLink(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read everything")
	}
	cfg := test_commands.WriteStandalone(t, readyCaddyfile)
	root := filepath.Join(filepath.Dir(cfg), "data", "caddy")
	target := filepath.Join(t.TempDir(), "real")
	cert := filepath.Join(target, "certificates", "local", "shop.example.de")
	if err := os.MkdirAll(cert, 0o700); err != nil {
		t.Fatal(err)
	}
	crt := filepath.Join(cert, "shop.example.de.crt")
	if err := os.WriteFile(crt, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link inside the storage is not followed.
	if err := os.Symlink("/nonexistent", filepath.Join(target, "stray")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}
	old := readUnitSandbox
	defer func() { readUnitSandbox = old }()
	readUnitSandbox = func() unitSandbox { return unitSandbox{Known: true} }
	run := func() (string, error) {
		var err error
		out := test_commands.CaptureStdout(t, func() { err = runIngress([]string{"validate", "-config", cfg}) })
		return out, err
	}
	if out, err := run(); err != nil || !strings.Contains(out, "certificates: 1 in "+root+", readable and writable") || !strings.HasSuffix(out, "result: PASS\n") {
		t.Fatalf("link to an own storage: %v\n%s", err, out)
	}
	if err := os.Chmod(crt, 0o000); err != nil {
		t.Fatal(err)
	}
	out, err := run()
	_ = os.Chmod(crt, 0o600)
	if err == nil || !strings.Contains(out, "this user cannot read "+filepath.Join(root, "certificates", "local", "shop.example.de", "shop.example.de.crt")) || strings.Contains(out, "certificates:") {
		t.Fatalf("link to a storage with an unreadable file: %v\n%s", err, out)
	}
	if err := os.Chmod(target, 0o000); err != nil {
		t.Fatal(err)
	}
	out, err = run()
	_ = os.Chmod(target, 0o700)
	if err == nil || !strings.Contains(out, "result: REFUSE (certificate storage)") || strings.Contains(out, "none in") {
		t.Fatalf("link to a closed storage: %v\n%s", err, out)
	}
	// A link to nowhere.
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err == nil || !strings.Contains(out, "it is a link this user cannot follow") || !strings.Contains(out, "schild would not start") || strings.Contains(out, "chown") {
		t.Fatalf("dangling link: %v\n%s", err, out)
	}
}

// TestBelowResolvesLinks: a log path through a symbolic link is judged by
// where it really is.
func TestBelowResolvesLinks(t *testing.T) {
	dir := t.TempDir()
	real, other := filepath.Join(dir, "real"), filepath.Join(dir, "other")
	for _, d := range []string{real, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(real, "out")
	if err := os.Symlink(other, out); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, dir string
		want      bool
	}{
		{filepath.Join(link, "new", "a.log"), real, true}, // through a link into the directory
		{filepath.Join(real, "a.log"), link, true},        // the directory named by its link
		{filepath.Join(out, "a.log"), real, false},        // looks inside, is elsewhere
		{filepath.Join(out, "a.log"), other, true},
		{filepath.Join(dir, "missing", "a.log"), real, false},
	} {
		if got := below(c.path, c.dir); got != c.want {
			t.Errorf("below(%s, %s) = %v, want %v", c.path, c.dir, got, c.want)
		}
	}
}

// isReported: the command failed and printed why, so nobody prints it a second time.
func isReported(err error) bool {
	return err != nil && reflect.TypeOf(err) == reflect.TypeOf(command_line.Reported(err))
}
