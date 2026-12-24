package ingress_command

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// unitLogPaths are the directories the shipped schild.service lets schild
// write log files to, next to the data directory.
var unitLogPaths = []string{"/var/log/caddy"}

// fileAccess checks what the Caddyfile needs from the file system as the
// user who runs the command, without creating or changing anything: every
// log file must be writable (Caddy opens them at start, so schild would not
// start), every unix socket of a backend that exists should be reachable.
//
// File permissions are half of it under systemd: schild.service may write
// only to the data directory and /var/log/caddy (ProtectSystem=strict). A
// log directory elsewhere needs a drop-in. When systemctl shows the loaded
// unit, a log file outside its ReadWritePaths is a refusal; when systemd
// runs but the unit cannot be read, it is a warning with the drop-in, never
// silence. Without systemd (a container) there is no such sandbox.
//
// It prints one line per finding and returns the problems that keep schild
// from starting and the number of warnings.
func fileAccess(w io.Writer, adapted []byte, dataDir string) (problems []string, warnings int) {
	c := &fileAccessCheck{w: w, dataDir: dataDir, asRoot: os.Geteuid() == 0, unit: sync.OnceValue(readUnitSandbox)}
	for _, f := range caddy_config.LogFiles(adapted) {
		if c.logFileWritable(f) {
			c.logFileInSandbox(f)
		}
	}
	for _, s := range caddy_config.UnixSockets(adapted) {
		c.socketReachable(s)
	}
	return c.problems, c.warnings
}

// fileAccessCheck is one run of fileAccess.
type fileAccessCheck struct {
	w       io.Writer
	dataDir string
	asRoot  bool
	unit    func() unitSandbox

	// state
	problems []string
	warnings int
}

// logFileWritable is the half about the file permissions.
func (c *fileAccessCheck) logFileWritable(f string) bool {
	target, mode := f, uint32(accessWrite)
	if _, err := os.Lstat(f); errors.Is(err, os.ErrNotExist) {
		// Caddy creates the file and missing directories: the nearest
		// directory that exists must allow it.
		mode = accessWrite | accessExec
		for target = filepath.Dir(f); ; target = filepath.Dir(target) {
			if _, err := os.Lstat(target); err == nil || target == filepath.Dir(target) {
				break
			}
		}
	}
	if err := syscall.Access(target, mode); err != nil {
		dir := filepath.Dir(f)
		p := fmt.Sprintf("log file %s: this user cannot write %s (%v)", f, target, err)
		c.problems = append(c.problems, p)
		back := ""
		if !c.unit().None {
			back = fmt.Sprintf(" (the way back: sudo chown -R caddy %s)", command_line.ShellQuote(dir))
		}
		fmt.Fprintf(c.w, "  REFUSE    %s; give the directory to the user schild runs as: %s%s\n", p, ownerCommand(dir), back)
		return false
	}
	if !c.asRoot {
		fmt.Fprintf(c.w, "  ok        log file %s is writable for this user\n", f)
	}
	return true
}

// logFileInSandbox is the half about what systemd lets schild.service write.
func (c *fileAccessCheck) logFileInSandbox(f string) {
	in := func(dirs []string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return below(f, d) })
	}
	dir, unit := filepath.Dir(f), c.unit()
	shipped := c.dataDir != "" && below(f, c.dataDir) || in(unitLogPaths)
	dropIn := fmt.Sprintf("sudo systemctl edit schild, then the two lines: [Service] and ReadWritePaths=%s; afterwards sudo systemctl daemon-reload", dir)
	switch {
	case unit.None, unit.Known && !unit.Strict:
	case unit.Known && in(unit.Paths):
		fmt.Fprintf(c.w, "  ok        log file %s is inside what schild.service may write (ReadWritePaths, StateDirectory)\n", f)
	case unit.Known:
		p := fmt.Sprintf("log file %s: schild.service may not write to %s (ProtectSystem=strict, writable: %s)", f, dir, strings.Join(unit.Paths, " "))
		c.problems = append(c.problems, p)
		fmt.Fprintf(c.w, "  REFUSE    %s; add a drop-in: %s\n", p, dropIn)
	case !shipped && unit.Absent:
		c.warnings++
		fmt.Fprintf(c.w, "  warning   log file %s: schild.service is not installed on this system, so its sandbox was not checked. The shipped unit lets schild write only to the data directory and /var/log/caddy; with it schild does not start until %s is allowed. Add a drop-in once the unit is installed: %s\n", f, dir, dropIn)
	case !shipped:
		c.warnings++
		fmt.Fprintf(c.w, "  warning   log file %s: the sandbox of schild.service could not be read as this user (systemctl show needs the system bus). The shipped unit lets schild write only to the data directory and /var/log/caddy; schild does not start until %s is allowed. Add a drop-in: %s. Root can read the unit: sudo schild ingress validate checks the drop-in\n", f, dir, dropIn)
	}
}

// socketReachable looks at the unix socket of a backend, when it exists.
func (c *fileAccessCheck) socketReachable(s string) {
	if _, err := os.Stat(s); err != nil {
		return
	}
	if err := syscall.Access(s, accessRead|accessWrite); err != nil {
		c.warnings++
		fmt.Fprintf(c.w, "  warning   backend socket %s: this user cannot connect (%v); add the service user to the group of the socket, as your caddy user is\n", s, err)
	} else if !c.asRoot {
		fmt.Fprintf(c.w, "  ok        backend socket %s is reachable\n", s)
	}
}
