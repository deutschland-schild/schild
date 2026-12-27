package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard" // the modules and the adapter schild
	"github.com/deutschland-schild/schild/gateway/cmd/schild/internal/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/proxy_command"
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
	if os.Args[1] == "proxy" {
		path, err := proxy_command.Prepare(os.Args[2:], os.Getenv)
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "schild proxy: running", path)
		os.Args = []string{os.Args[0], "run", "--config", path}
	}
	os.Args = append(os.Args, missingFlags(os.Args[1:], os.Getenv)...)
	if os.Args[1] == "run" {
		if file, adapter := configFlags(os.Args[1:]); adapter == "schild" {
			if err := prepareRun(file); err != nil {
				return err
			}
		}
	}
	if os.Args[1] == "reload" {
		if err := findsGateway(os.Args[1:]); err != nil {
			return err
		}
	}
	// schild sets the memory limit itself (ADR-0003).
	return os.Setenv("AUTOMEMLIMIT", "off")
}

// findsGateway refuses schild reload when no gateway has its admin socket in the data directory
// of the config. Caddy would only say that it cannot open the socket, also after somebody
// changed data_dir, which a reload cannot do.
func findsGateway(args []string) error {
	file, adapter := configFlags(args)
	if adapter != "schild" || slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--address") }) {
		return nil
	}
	settings, err := caddy_config.LoadSettings(file)
	if err != nil {
		return err
	}
	dir := settings.DataDirectory("")
	if _, err := os.Stat(host_commands.SocketPath(dir)); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no schild runs with the data directory %s. Start schild first. If you changed data_dir or SCHILD_DATA_DIR, restart schild to apply it, or take the change back: a reload cannot change it", dir)
	}
	return nil // Caddy says what else is wrong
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
		"data":   "set data_dir in the Caddyfile",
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

// prepareRun checks the config at path and takes the gateway lock of its
// data directory, both before Caddy starts: Caddy opens its admin socket in
// that directory first, and would take the place of the socket of a gateway
// that runs there.
func prepareRun(path string) error {
	dir, err := preflight.BeforeRun(path, logger())
	if err != nil {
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
