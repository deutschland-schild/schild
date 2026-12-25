package ingress_command

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// storedCertificates counts the certificates in a Caddy storage root;
// exists says whether the root is there at all.
func storedCertificates(root string) (n int, exists bool) {
	if _, err := os.Stat(root); err != nil {
		return 0, false
	}
	certs, _ := filepath.Glob(filepath.Join(root, "certificates", "*", "*", "*.crt"))
	return len(certs), true
}

// Modes of access(2).
const (
	accessExec  = 1
	accessWrite = 2
	accessRead  = 4
)

// storageFinding is one reason to refuse a certificate storage and what it
// would mean for schild.
// Fix is set when a chown would not help.
type storageFinding struct{ Text, Consequence, Fix string }

// storageState is what storageAccess found.
type storageState struct {
	Exists bool
	root   string
	broken string // the root itself cannot be used
	// The first path this user cannot read, the first it cannot write, and
	// how many more of each.
	unreadable, unwritable         string
	moreUnreadable, moreUnwritable int
}

func (s storageState) findings() []storageFinding {
	var out []storageFinding
	more := func(n int) string {
		if n == 0 {
			return ""
		}
		return fmt.Sprintf(" and %d more", n)
	}
	if s.broken != "" {
		out = append(out, storageFinding{fmt.Sprintf("certificate storage %s: %s", s.root, s.broken), "schild would not start",
			"Make it a directory or a link to one, or remove it and schild creates it"})
	}
	if s.unreadable != "" {
		out = append(out, storageFinding{fmt.Sprintf("certificate storage %s: this user cannot read %s%s", s.root, s.unreadable, more(s.moreUnreadable)),
			"schild cannot load what is in there, so it would not start or the sites would fail", ""})
	}
	if s.unwritable != "" {
		out = append(out, storageFinding{fmt.Sprintf("certificate storage %s: this user cannot write %s%s", s.root, s.unwritable, more(s.moreUnwritable)),
			"schild starts, but could not renew or store certificates", ""})
	}
	return out
}

// storageAccess checks that the user who runs the command can use a
// certificate storage that exists: every directory and every file in it
// (certificates, keys, the local CA, the ACME account). What it cannot read
// keeps schild from starting or a site from answering; what it cannot write
// breaks the next renewal. A root that is a symbolic link is followed and
// its target walked; links inside the storage are skipped. A storage that
// does not exist yet is fine: schild creates it.
func storageAccess(root string) storageState {
	st := storageState{root: root}
	if _, err := os.Lstat(root); err != nil {
		// Not there yet is fine. Not reachable is a matter of the
		// directories above it, which the walk below cannot name.
		if !errors.Is(err, os.ErrNotExist) {
			st.unreadable = fmt.Sprintf("%s (%v)", root, err)
		}
		return st
	}
	st.Exists = true
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		st.broken = fmt.Sprintf("it is a link this user cannot follow (%v)", err)
		return st
	}
	if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
		st.broken = fmt.Sprintf("%s is not a directory", real)
		return st
	}
	note := func(p string, read bool, err error) {
		// Named as the admin wrote the storage, not as the link resolves.
		entry := fmt.Sprintf("%s (%v)", root+strings.TrimPrefix(p, real), err)
		switch {
		case read && st.unreadable == "":
			st.unreadable = entry
		case read:
			st.moreUnreadable++
		case st.unwritable == "":
			st.unwritable = entry
		default:
			st.moreUnwritable++
		}
	}
	_ = filepath.WalkDir(real, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			note(p, true, err)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		read := uint32(accessRead)
		switch {
		case d.IsDir():
			read |= accessExec
		case !d.Type().IsRegular():
			return nil
		}
		if err := syscall.Access(p, read); err != nil {
			note(p, true, err)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err := syscall.Access(p, accessWrite); err != nil {
			note(p, false, err)
		}
		return nil
	})
	return st
}

// dataDirAccess checks the data directory, where schild keeps gateway.lock
// and its databases: it must be readable and writable for this user, and so
// must the files directly in it. A directory that does not exist yet must
// be creatable (under systemd the unit creates it: StateDirectory). It
// returns "" when all is well.
func dataDirAccess(dir string) string {
	if dir == "" {
		return ""
	}
	real := resolveExisting(dir)
	// The StateDirectory of schild.service: systemd creates it and hands it
	// to the service user at every start, whoever owns it now.
	managed := false
	if u := readUnitSandbox(); u.Known {
		for _, p := range u.State {
			managed = managed || filepath.Clean(dir) == p
		}
	}
	fi, err := os.Stat(real)
	if errors.Is(err, os.ErrNotExist) {
		if managed {
			return ""
		}
		parent := real
		for {
			parent = filepath.Dir(parent)
			if _, err := os.Stat(parent); err == nil || parent == filepath.Dir(parent) {
				break
			}
		}
		if err := syscall.Access(parent, accessWrite|accessExec); err != nil {
			return fmt.Sprintf("data directory %s: it does not exist and this user cannot create it in %s (%v)", dir, parent, err)
		}
		return ""
	}
	if err != nil {
		return fmt.Sprintf("data directory %s: this user cannot reach it (%v)", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Sprintf("data directory %s: not a directory", dir)
	}
	if err := syscall.Access(real, accessRead|accessWrite|accessExec); err != nil {
		if managed {
			return ""
		}
		return fmt.Sprintf("data directory %s: this user cannot read and write it (%v)", dir, err)
	}
	entries, _ := os.ReadDir(real)
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(real, e.Name())
		if err := syscall.Access(p, accessRead|accessWrite); err != nil {
			return fmt.Sprintf("data directory %s: this user cannot read and write %s (%v)", dir, filepath.Join(dir, e.Name()), err)
		}
	}
	return ""
}

// ownerCommand is the command that hands dir to the user who runs the
// check, with a mkdir when dir does not exist yet. As root that user is not
// known: the command names the user of schild.service. Without systemd (a
// container) the user often has no name, there is no sudo and the directory
// is a volume: the command is numeric, to be run as root wherever the
// volume is mounted.
func ownerCommand(dir string) string {
	uid := os.Getuid()
	_, statErr := os.Stat(dir)
	missing := errors.Is(statErr, os.ErrNotExist)
	q := command_line.ShellQuote(dir)
	if uid != 0 && readUnitSandbox().None {
		cmd := fmt.Sprintf("chown -R %d:%d %s", uid, os.Getgid(), q)
		if missing {
			cmd = "mkdir -p " + q + " && " + cmd
		}
		return cmd + " (as root, in a container that mounts the volume)"
	}
	owner := "schild:schild"
	if uid != 0 {
		owner = fmt.Sprintf("%d:%d", uid, os.Getgid())
		if u, err := user.Current(); err == nil && u.Username != "" {
			owner = u.Username
			if g, err := user.LookupGroupId(u.Gid); err == nil && g.Name != "" {
				owner += ":" + g.Name
			}
		}
	}
	cmd := "sudo chown -R " + owner + " " + q
	if missing {
		cmd = "sudo mkdir -p " + q + " && " + cmd
	}
	return cmd
}

// resolveExisting resolves the symbolic links in the part of path that
// exists and keeps the rest as written.
func resolveExisting(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// below reports whether path is dir or inside it. Symbolic links in the
// parts of both that exist are resolved first, so a log path through a link
// is judged by where it really is.
func below(path, dir string) bool {
	rel, err := filepath.Rel(resolveExisting(dir), resolveExisting(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
