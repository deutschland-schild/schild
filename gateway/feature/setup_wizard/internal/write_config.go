package internal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// mkdirAllReadable creates dir and its missing parents with mode 0755, also
// under a tight umask (077), so the service user can reach the file.
// Directories that exist already keep their mode.
func mkdirAllReadable(dir string) error {
	var created []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil || d == filepath.Dir(d) {
			break
		}
		created = append(created, d)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, d := range created {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// writeConfig writes b to path with mode 0644. Without force an existing
// file (also a dangling symlink) is never touched; with force it is replaced
// in one step, so a reader never sees half a file.
func writeConfig(path string, b []byte, force bool) error {
	dir := filepath.Dir(path)
	if err := mkdirAllReadable(dir); err != nil {
		return err
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists and is kept. Use another --config FILE, or --force to replace it", path)
		}
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			_ = os.Remove(path)
			return err
		}
		if err := f.Chmod(0o644); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".Caddyfile.*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// defaultNodeName is the name of a gateway on this host.
func defaultNodeName(hostname func() (string, error)) string {
	name, _ := hostname() // "" gives the fallback
	return gateway_settings.NodeNameOf(name)
}

func checkNodeName(name string) error {
	if !gateway_settings.ValidNodeName(name) {
		return fmt.Errorf("--node-name %q: lowercase letters, digits and \"-\", at most 63 characters, not starting with \"-\"", name)
	}
	return nil
}
