package impl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// AllowCommand is `schild allow`.
var AllowCommand = command_line.Command{
	Name:  "allow",
	Short: "Shows and changes the local allowlist",
	Long: `  schild allow IP|CIDR|HOST [--ttl 24h|7d|30d|never] [--label TEXT] [--level no_block|bypass_waf]
  schild allow --mine [--ttl ...] [--label TEXT] allow the address of the current SSH session (SSH_CONNECTION)
  schild allow list | rm ID
      show or remove local allowlist entries`,
	Run: runAllowCommand,
}

func runAllowCommand(args []string) error {
	fs := flag.NewFlagSet("allow", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Caddyfile of schild (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or data_dir)")
	ttl := fs.String("ttl", "7d", "24h, 7d, 30d or never")
	label := fs.String("label", "", "label shown in the dashboard")
	level := fs.String("level", allowlist.AllowNoBlock, "no_block or bypass_waf")
	mine := fs.Bool("mine", false, "allow the address of the current SSH session (SSH_CONNECTION or SSH_CLIENT)")
	if len(args) == 0 {
		return errors.New("allow: IP, CIDR, host, --mine, list or rm ID")
	}
	// Flags anywhere: schild allow --mine --ttl 30d, schild allow 203.0.113.7
	// --ttl 24h, schild allow rm ID --config FILE (FEAT-04 fix round 2: --config
	// after the ID was ignored and /etc/schild/Caddyfile opened).
	pos := command_line.ParseInterleaved(fs, args)
	target := ""
	if len(pos) > 0 {
		target, pos = pos[0], pos[1:]
	}
	if *mine {
		ip, err := sshClientIP(os.Getenv)
		if err != nil {
			return err
		}
		target = ip
		if *label == "" {
			*label = "My IP (SSH)"
		}
	}
	if target == "" {
		return errors.New("allow: IP, CIDR, host, --mine, list or rm ID")
	}
	st, al, err := outbox.Open(*cfgPath, *data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch target {
	case "list":
		return listAllowlist(ctx, st)
	case "rm":
		return removeFromAllowlist(ctx, st, al, pos)
	}
	return addToAllowlist(ctx, st, al, target, allowlist.RequestedAllowlistEntry{Label: *label, Level: *level, TTL: *ttl})
}

func listAllowlist(ctx context.Context, st *store.Store) error {
	es, err := st.ListAllow(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tADDRESS\tLEVEL\tEXPIRES\tSOURCE\tLABEL")
	for _, e := range es {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.ID, e.IP+e.CIDR+e.Host, e.Level, e.Expires, e.Source, e.Label)
	}
	return tw.Flush()
}

func removeFromAllowlist(ctx context.Context, st *store.Store, al audit_log.RecordsChanges, pos []string) error {
	if len(pos) < 1 {
		return errors.New("allow rm ID")
	}
	// The entry that goes and its audit entry are one transaction.
	return al.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		es, err := st.ListAllow(ctx)
		if err != nil {
			return err
		}
		if err := st.DeleteAllow(ctx, pos[0]); err != nil {
			return err
		}
		for i := range es {
			if es[i].ID == pos[0] {
				rec.Add(audit_log.AuditEntry{Action: "allowlist.remove", Operation: "cli:allow rm", Actor: audit_log.CLI(command_line.Account()), Subject: es[i].ID, Before: allowState(&es[i])})
			}
		}
		return nil
	})
}

func addToAllowlist(ctx context.Context, st *store.Store, al audit_log.RecordsChanges, target string, in allowlist.RequestedAllowlistEntry) error {
	switch {
	case strings.Contains(target, "/"):
		in.CIDR = target
	case strings.ContainsAny(target, ":") || strings.Trim(target, "0123456789.") == "":
		in.IP = target
	default:
		in.Host = target
	}
	if in.Label == "" {
		in.Label = "CLI " + target
		if len(in.Label) > 64 {
			in.Label = in.Label[:64]
		}
	}
	e, errs := in.Validate(time.Now().UTC())
	if len(errs) > 0 {
		for k, v := range errs {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", k, v)
		}
		return errors.New("allow: invalid input")
	}
	e.Source = "cli"
	if err := al.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := st.AddAllow(ctx, e); err != nil {
			return err
		}
		rec.Add(audit_log.AuditEntry{Action: "allowlist.add", Operation: "cli:allow", Actor: audit_log.CLI(command_line.Account()), Subject: e.ID, After: allowState(e)})
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "allowed %s (%s) until %s, id %s - a running schild picks it up within a few seconds\n", target, e.Level, e.Expires, e.ID)
	return nil
}

// allowState is what an audit entry records of an allowlist entry.
func allowState(e *store.AllowEntry) map[string]any {
	m := map[string]any{}
	for k, v := range map[string]string{"ip": e.IP, "cidr": e.CIDR, "host": e.Host, "label": e.Label, "level": e.Level, "expires": e.Expires} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

// sshClientIP returns the client address of the current SSH session.
func sshClientIP(getenv func(string) string) (string, error) {
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(getenv(k)); len(f) > 0 {
			if ip, err := netip.ParseAddr(f[0]); err == nil {
				return ip.Unmap().String(), nil
			}
		}
	}
	return "", errors.New("allow --mine: no SSH session found (SSH_CONNECTION and SSH_CLIENT are empty); " +
		"sudo and containers do not pass it on: sudo schild allow \"${SSH_CONNECTION%% *}\", " +
		"docker exec -e SSH_CONNECTION=\"$SSH_CONNECTION\" ..., or give the address: schild allow 203.0.113.7")
}
