package main

import (
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/spf13/pflag"
)

// missingFlags are the flags to add to args, a command of Caddy that reads a
// configuration (stop finds the admin socket in it): without --config it is $SCHILD_CONFIG, else
// /etc/schild/schild.yaml, and a YAML file is a schild.yaml. Caddy itself has
// no defaults for the two. What the caller names stays, so a Caddyfile or a
// Caddy JSON works as with caddy.
func missingFlags(args []string, getenv func(string) string) []string {
	switch args[0] {
	case "run", "start", "stop", "reload", "validate", "adapt":
	default:
		return nil
	}
	file, adapter := configFlags(args)
	switch ext := strings.ToLower(filepath.Ext(file)); {
	case file == "" && adapter == "":
		return []string{"--config", caddy_config.SettingsPath("", getenv), "--adapter", "schild"}
	case file == "" && adapter == "schild":
		return []string{"--config", caddy_config.SettingsPath("", getenv)}
	case adapter == "" && (ext == ".yaml" || ext == ".yml"):
		return []string{"--adapter", "schild"}
	}
	return nil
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
