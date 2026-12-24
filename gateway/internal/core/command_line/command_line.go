// Package command_line is what the commands of the host share, such as `schild allow`:
// how they are registered, read their flags, open the store and name who ran them. A
// feature brings its own commands (impl/command_*.go) and registers them in its package
// caddymodule.
package command_line

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/spf13/cobra"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Command is a command of the host next to those of Caddy.
type Command struct {
	Name, Short, Long string
	// Run reads the flags itself, with one dash or two.
	Run func(args []string) error
}

// Register adds a command of schild to those of Caddy. Call it in the init of a
// package caddymodule.
func Register(c Command) {
	caddycmd.RegisterCommand(caddycmd.Command{Name: c.Name, Short: c.Short, Long: c.Long, CobraFunc: func(cmd *cobra.Command) {
		cmd.DisableFlagParsing = true
		cmd.Run = func(_ *cobra.Command, args []string) { ExitOn(c.Run(args)) }
	}})
}

// ExitOn ends the process with status 1 when a command failed.
func ExitOn(err error) {
	if err == nil {
		return
	}
	if !errors.As(err, new(ReportedError)) {
		fmt.Fprintln(os.Stderr, "schild:", err)
	}
	os.Exit(1)
}

// ReportedError is an error the command printed already, so nobody prints it again: two
// streams would mix the report.
type ReportedError struct{ error }

// Reported marks err as printed.
func Reported(err error) error { return ReportedError{err} }

func (e ReportedError) Unwrap() error { return e.error }

// HostAccount is the host account that runs the command, as the command sees
// it: the account behind sudo first. A hint for the audit log, not a proof.
func HostAccount(getenv func(string) string, current func() string) string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := getenv(k); v != "" {
			return v
		}
	}
	return current()
}

// Actor is the actor of the audit entries of this command.
func Actor() audit_log.Actor { return audit_log.CLI(Account()) }

// OpenAudited opens the store of a command that changes it, with the audit
// log that writes into its outbox (contracts/audit.md section 4): the change
// and its entry are one transaction, also while schild is stopped.
func OpenAudited(cfgPath, data string) (*store.Store, *audit_log.Log, error) {
	cfg, _, err := caddy_config.LoadSettings(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(filepath.Join(caddy_config.DataDir(cfg, data), "schild.db"))
	if err != nil {
		return nil, nil, err
	}
	return st, audit_log.ForStore(context.Background(), st, cfg.NodeName), nil
}

// ParseInterleaved parses flags that stand before, between or after the
// positional arguments and returns the positional ones in order ("--"
// ends the flags).
func ParseInterleaved(fs *flag.FlagSet, args []string) []string {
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

// Account is the HostAccount of this process.
func Account() string { return HostAccount(os.Getenv, currentUser) }

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}
