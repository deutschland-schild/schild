package ingress_command

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// unitSandbox is what systemd lets schild.service write to.
type unitSandbox struct {
	None   bool     // this system does not run systemd (a container): no unit, no sandbox
	Absent bool     // systemd runs, but schild.service is not installed
	Known  bool     // systemctl answered and the unit is loaded
	Strict bool     // ProtectSystem=strict: only ReadWritePaths are writable
	Paths  []string // writable: ReadWritePaths without the "-" and "+" prefixes, StateDirectory, LogsDirectory
	State  []string // StateDirectory: systemd creates these and hands them to the service user at start
}

// readUnitSandbox asks systemd for the sandbox of schild.service (with its
// drop-ins). Replaced in tests.
var readUnitSandbox = func() unitSandbox {
	// The test of sd_booted(3): systemd is the init system of this machine.
	if _, err := os.Lstat("/run/systemd/system"); err != nil {
		return unitSandbox{None: true}
	}
	bin, err := exec.LookPath("systemctl")
	if err != nil {
		return unitSandbox{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "show", "schild.service", "-p", "LoadState", "-p", "ProtectSystem", "-p", "ReadWritePaths", "-p", "StateDirectory", "-p", "LogsDirectory").Output()
	if err != nil {
		return unitSandbox{}
	}
	return parseUnitSandbox(string(out))
}

// parseUnitSandbox reads the output of `systemctl show -p LoadState -p
// ProtectSystem -p ReadWritePaths -p StateDirectory -p LogsDirectory`.
// StateDirectory=schild makes /var/lib/schild writable, LogsDirectory=NAME
// would make /var/log/NAME writable.
func parseUnitSandbox(out string) unitSandbox {
	var u unitSandbox
	loaded, seen := false, false
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			loaded = v == "loaded"
			u.Absent = v == "not-found"
		case "ProtectSystem":
			seen = true
			u.Strict = v == "strict"
		case "ReadWritePaths":
			for _, p := range strings.Fields(v) {
				if p = strings.TrimLeft(p, "-+"); p != "" {
					u.Paths = append(u.Paths, filepath.Clean(p))
				}
			}
		case "StateDirectory", "LogsDirectory":
			base := "/var/lib"
			if k == "LogsDirectory" {
				base = "/var/log"
			}
			for _, p := range strings.Fields(v) {
				// "name:link" names a symlink too; the directory is the first part.
				name, _, _ := strings.Cut(p, ":")
				u.Paths = append(u.Paths, filepath.Join(base, name))
				if k == "StateDirectory" {
					u.State = append(u.State, filepath.Join(base, name))
				}
			}
		}
	}
	u.Known = loaded && seen
	return u
}
