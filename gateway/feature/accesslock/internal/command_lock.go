package internal

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// LockCommand is `schild lock`.
var LockCommand = command_line.Command{
	Name:  "lock",
	Short: "Sets, ends and lists access locks of websites",
	Long: `  schild lock on WEBSITE [--path PATH]... [--except PATH]... [--address IP|CIDR]... [--own-networks]
                  [--password-stdin] [--message TEXT]
      host only: access lock of a website, whole website or paths
  schild lock off WEBSITE | status
      off at once, or list the locks in force (schild lock -h)`,
	Run: runLockCommand,
}

const lockUsage = `schild lock on WEBSITE [--path PATH]... [--except PATH]...
                      [--address IP|CIDR]... [--own-networks] [--password-stdin] [--message TEXT]
schild lock off WEBSITE
schild lock status
       [--config FILE] [--data DIR]

Host only. The access lock of a website, for example when a known gap
has no patch yet. Without --path the whole website needs a way in: everyone
else gets a maintenance page (503), nothing of theirs reaches the app. With --path
only those paths are protected (repeat it; /wp-admin/* covers /wp-admin and
everything below).

Conditions, give at least one; every one given must hold:
  --password-stdin   a shared password, read as one line from stdin (8 to 128
                    characters); without it a stored password stays
  --address          an IP or a network (repeat it)
  --own-networks     every address of the allowlist
--address and --own-networks are one condition: either list is enough. With a
password as well, only those addresses get the login form.

--except keeps a path of a site lock reachable for everyone, for example a
payment webhook (the app is reachable there).

The lock is on until schild lock off, in force before the command returns
and survives a restart.
Every change ends all logins of the website. WEBSITE is the id the dashboard
shows (schild lock status lists the ones in force).

The command goes through the gateway's local control path, so schild has to
run.

Exit codes: 0 done, 1 error or refused, 2 usage.
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func runLockCommand(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, lockUsage)
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("lock "+sub, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, lockUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "Caddyfile of schild (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default data_dir, else $SCHILD_DATA_DIR)")
	var paths, except, addresses stringList
	fs.Var(&paths, "path", "protect only this path (repeatable)")
	fs.Var(&except, "except", "path of a site lock that stays reachable (repeatable)")
	fs.Var(&addresses, "address", "only this IP or network (repeatable)")
	own := fs.Bool("own-networks", false, "only the addresses of the allowlist")
	pwStdin := fs.Bool("password-stdin", false, "read the shared password as one line from stdin")
	message := fs.String("message", "", "text of the maintenance page")
	pos := command_line.ParseInterleaved(fs, args[1:])
	var run func(ctx context.Context, dir string, w io.Writer) error
	switch sub {
	case "on":
		if len(pos) != 1 {
			fs.Usage()
			os.Exit(2)
		}
		req := lockSpec(pos[0], paths, except, addresses, *own, *message)
		if *pwStdin {
			pw, err := readPassword(os.Stdin)
			if err != nil {
				return err
			}
			req.Password = pw
		}
		run = func(ctx context.Context, dir string, w io.Writer) error { return turnLockOn(ctx, dir, req, w) }
	case "off":
		if len(pos) != 1 {
			fs.Usage()
			os.Exit(2)
		}
		run = func(ctx context.Context, dir string, w io.Writer) error { return turnLockOff(ctx, dir, pos[0], w) }
	case "status":
		if len(pos) != 0 {
			fs.Usage()
			os.Exit(2)
		}
		run = showLocks
	default:
		fmt.Fprint(os.Stderr, lockUsage)
		os.Exit(2)
	}
	cfg, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return run(ctx, cfg.DataDirectory(*data), os.Stdout)
}

// lockSpec builds the protection of `schild lock on`.
func lockSpec(website string, paths, except, addresses []string, own bool, message string) lockOnRequest {
	req := lockOnRequest{Website: website, Scope: access.ScopeSite, Paths: paths, Except: except, Addresses: addresses, OwnNetworks: own, Message: message}
	if len(paths) > 0 {
		req.Scope = access.ScopePaths
	}
	return req
}

func readPassword(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("lock on: password: %w", err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if len(pw) < access.MinPasswordLen || len(pw) > access.MaxPasswordLen {
		return "", errors.New("lock on: the password needs 8 to 128 characters")
	}
	return pw, nil
}

// turnLockOn is `schild lock on` at the running gateway of dir.
func turnLockOn(ctx context.Context, dir string, req lockOnRequest, w io.Writer) error {
	answer, err := lockOnOperation.Call(ctx, dir, req)
	if err != nil {
		return lockError(err)
	}
	fmt.Fprintf(w, "access lock on for %s, every login of it ended\n", req.Website)
	printLocks(w, answer.Locks)
	return nil
}

// turnLockOff is `schild lock off` at the running gateway of dir.
func turnLockOff(ctx context.Context, dir, website string, w io.Writer) error {
	answer, err := lockOffOperation.Call(ctx, dir, lockOffRequest{Website: website})
	if err != nil {
		return lockError(err)
	}
	if answer.Removed {
		fmt.Fprintf(w, "access lock off for %s\n", website)
	} else {
		fmt.Fprintf(w, "%s had no access lock\n", website)
	}
	printLocks(w, answer.Locks)
	return nil
}

// showLocks is `schild lock status` at the running gateway of dir.
func showLocks(ctx context.Context, dir string, w io.Writer) error {
	answer, err := lockStatusOperation.Call(ctx, dir, lockStatusRequest{})
	if err != nil {
		return lockError(err)
	}
	printLocks(w, answer.Locks)
	return nil
}

// lockError says what became of the lock when the gateway did not do what the command asked.
func lockError(err error) error {
	switch {
	case errors.Is(err, host_commands.ErrUnavailable):
		return errors.New("lock: schild does not answer on its control path; nothing was changed")
	case errors.Is(err, host_commands.ErrRefused):
		return fmt.Errorf("lock: refused, nothing changed: %w", err)
	}
	return fmt.Errorf("lock: %w", err)
}

func printLocks(w io.Writer, locks []lockInForce) {
	if len(locks) == 0 {
		fmt.Fprintln(w, "no access lock in force")
		return
	}
	for _, x := range locks {
		var from []string
		if len(x.Addresses) > 0 {
			from = append(from, "addresses "+strings.Join(x.Addresses, ","))
		}
		if x.OwnNetworks {
			from = append(from, "own networks")
		}
		var ways []string
		if x.Password {
			ways = append(ways, "password")
		}
		if len(from) > 0 {
			ways = append(ways, "from "+strings.Join(from, " or "))
		}
		what := "whole website"
		if x.Maintenance {
			what = "maintenance mode, whole website"
		}
		if x.Scope == access.ScopePaths {
			what = "paths " + strings.Join(x.Paths, ",")
		}
		fmt.Fprintf(w, "%s: %s, needs: %s", x.Website, what, strings.Join(ways, " and "))
		if len(x.Except) > 0 {
			fmt.Fprintf(w, ", except %s", strings.Join(x.Except, ","))
		}
		fmt.Fprintln(w)
	}
}
