package main

import (
	"flag"
	"log/slog"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcli"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

func logger() *slog.Logger { return hostcli.Logger("schild") }

func openStore(cfgPath, data string) (*store.Store, string, error) {
	cfg, _, err := app.LoadConfig(cfgPath)
	if err != nil {
		return nil, "", err
	}
	dir := app.DataDir(cfg, data)
	st, err := store.Open(filepath.Join(dir, "schild.db"))
	return st, dir, err
}

// parseInterleaved parses flags that stand before, between or after the
// positional arguments and returns the positional ones in order ("--"
// ends the flags).
func parseInterleaved(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return pos
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos
		}
		if len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
			return append(pos, rest...)
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
