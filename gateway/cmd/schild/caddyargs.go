package main

import (
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/spf13/pflag"
)

// missingFlags are the flags to add to args, a command of Caddy that reads a
// configuration (stop finds the admin socket in it): without --config it is $SCHILD_CONFIG, else
// /etc/schild/Caddyfile, and the adapter schild reads every config that is no JSON. What the
// caller names stays, so `--adapter caddyfile` works as with caddy.
func missingFlags(args []string, getenv func(string) string) []string {
	switch args[0] {
	case "run", "start", "stop", "reload", "validate", "adapt":
	default:
		return nil
	}
	var missing []string
	file, adapter := configFlags(args)
	if file == "" && (adapter == "" || adapter == "schild") {
		file = gateway_settings.ConfigPath("", getenv)
		missing = append(missing, "--config", file)
	}
	if adapter == "" && !strings.EqualFold(filepath.Ext(file), ".json") {
		missing = append(missing, "--adapter", "schild")
	}
	return missing
}

// configFlags reads --config and --adapter with the flag package of Caddy's
// command line. All other flags are left to Caddy.
func configFlags(args []string) (file, adapter string) {
	fs := pflag.NewFlagSet("", pflag.ContinueOnError)
	fs.ParseErrorsAllowlist.UnknownFlags = true
	fs.Usage = func() {}
	fs.StringVarP(&file, "config", "c", "", "")
	fs.StringVarP(&adapter, "adapter", "a", "", "")
	_ = fs.Parse(args) // Caddy reports what is wrong
	return file, adapter
}
