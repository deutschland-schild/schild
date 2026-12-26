// Package command_line is what the commands of the host share, such as `schild allow`:
// how they are registered, read their flags and name who ran them. A
// feature brings its own commands (internal/command_*.go) and registers them in its package
// caddymodule.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package command_line

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/spf13/cobra"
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
	if !errors.As(err, new(reportedError)) {
		fmt.Fprintln(os.Stderr, "schild:", err)
	}
	os.Exit(1)
}

// reportedError is an error the command printed already, so nobody prints it again: two
// streams would mix the report.
type reportedError struct{ error }

// Reported marks err as printed.
func Reported(err error) error { return reportedError{err} }

func (e reportedError) Unwrap() error { return e.error }

// hostAccount is the host account that runs the command, as the command sees
// it: the account behind sudo first. A hint for the audit log, not a proof.
func hostAccount(getenv func(string) string, current func() string) string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := getenv(k); v != "" {
			return v
		}
	}
	return current()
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

// Account is the hostAccount of this process.
func Account() string { return hostAccount(os.Getenv, currentUser) }

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}
