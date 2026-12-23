package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/deutschland-schild/schild/contract/preflight"
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard" // the modules and the adapter schild
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

func init() {
	caddy.CustomBinaryName = "schild"
	caddy.CustomLongDescription = longDescription
	// `schild version` starts with a line of its own: scripts read it.
	caddy.CustomVersion = buildinfo.String() + "\n  caddy"
}

// prepareCaddy runs before Caddy's command line: it adds the flags the caller
// left out, and for schild run it does the checks and takes the lock.
func prepareCaddy() error {
	if len(os.Args) < 2 {
		return nil // Caddy prints the help
	}
	switch os.Args[1] {
	case "upgrade", "add-package", "remove-package":
		return fmt.Errorf("%s would replace this binary with a Caddy without schild: update schild as you installed it", os.Args[1])
	}
	if err := oldRunFlag(os.Args[1:]); err != nil {
		return err
	}
	os.Args = append(os.Args, missingFlags(os.Args[1:], os.Getenv)...)
	if os.Args[1] == "run" {
		if file, adapter := configFlags(os.Args[1:]); adapter == "schild" {
			if err := prepareRun(file); err != nil {
				return err
			}
		}
	}
	// schild sets the memory limit itself (ADR-0003).
	return os.Setenv("AUTOMEMLIMIT", "off")
}

// oldRunFlag refuses the flags schild run had before it became Caddy's. Caddy
// would read -config as the short flag -c with the value "onfig".
//
// Deprecated: it only helps with the update from 0.1.0-alpha.17 and older. It
// goes in a later release.
func oldRunFlag(args []string) error {
	if args[0] != "run" {
		return nil
	}
	instead := map[string]string{
		"config": "use schild run --config FILE",
		"data":   "set SCHILD_DATA_DIR=DIR",
		"check":  "use schild preflight",
	}
	for _, a := range args[1:] {
		name, _, _ := strings.Cut(strings.TrimPrefix(a, "-"), "=")
		if use := instead[name]; use != "" && !strings.HasPrefix(a, "--") {
			return fmt.Errorf("schild run no longer has the flag -%s: %s", name, use)
		}
	}
	return nil
}

// unlock holds the gateway lock for the life of the process: without a
// reference Go would close the lock file, and the lock with it.
var unlock func()

// prepareRun checks the schild.yaml at path and takes the gateway lock of its
// data directory, both before Caddy starts: Caddy opens its admin socket in
// that directory first, and would take the place of the socket of a gateway
// that runs there.
func prepareRun(path string) error {
	cfg, _, err := config_file.Load(path)
	if err != nil {
		return err
	}
	if err := core.CheckHostAgents(cfg, os.Getenv); err != nil {
		return err
	}
	if err := preflight.Site(cfg).Enforce(logger()); err != nil {
		return err
	}
	dir := config_file.DataDir(cfg, "")
	if err := checkIngress(cfg, dir, false); err != nil {
		return err
	}
	if err := checkBudget(cfg, dir, false); err != nil {
		return err
	}
	unlock, err = host_commands.Lock(dir)
	if errors.Is(err, host_commands.ErrLocked) {
		return fmt.Errorf("data directory %s is in use by another schild process (a running gateway or schild dashboard reset-password); not started", dir)
	}
	if err != nil {
		return fmt.Errorf("gateway lock %s: %w", host_commands.LockPath(dir), err)
	}
	return nil
}
