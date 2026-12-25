package impl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// ClusterCommand is `schild cluster`.
var ClusterCommand = command_line.Command{
	Name:  "cluster",
	Short: "Manages a group of gateways",
	Long: `  schild cluster secret | status | remove NODE | drain
      a group of gateways that share their address blocks from node to
      node, no store beside them; set up by cluster.secret_file and
      cluster.peers in the Caddyfile (schild cluster -h)`,
	Run: runClusterCommand,
}

const clusterUsage = `schild cluster secret                  print a new group secret for cluster.secret_file
schild cluster status                  members, last contact, records held
schild cluster remove NODE             end the membership of a node (name or id); no member talks to it afterwards
schild cluster drain                   take this node out of traffic and stop it: the readiness answer turns to
                                       503, it stops after cluster.drain.delay_s (as on systemctl stop)
Common flags: --config FILE (the Caddyfile that schild runs with), --data DIR

A group shares address blocks, the settings made in the dashboard, logins,
certificates, counts, events and requests between its gateways (MVP-27). The
node's name is cluster.name, with cluster.name_from_host its host name, else
node_name; its address is cluster.advertise or cluster.listen. All
cluster settings lie in the Caddyfile: the block cluster { ... } in the global option schild.

A group is set up by configuration: the same cluster.secret_file and cluster.peers on every
node, deployed like the rest of the configuration (Ansible, for example). A node lets itself
into the group when schild starts.`

// runClusterCommand sets up and shows the group of this gateway on the host
// (ADR-0010). Like tokens, membership is never changed through the
// dashboard or an API.
func runClusterCommand(args []string) error {
	return runCluster(args, os.Stdout, time.Now)
}

func runCluster(args []string, out io.Writer, now func() time.Time) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(out, clusterUsage)
		return nil
	}
	sub := args[0]
	if sub == "secret" {
		secret, err := mesh.NewSecret()
		if err != nil {
			return err
		}
		fmt.Fprintln(out, secret)
		return nil
	}
	fs := flag.NewFlagSet("cluster "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "Caddyfile of schild, or the JSON of Caddy (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or data_dir)")
	pos := command_line.ParseInterleaved(fs, args[1:])
	cfg, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	var settings config.ClusterConfig
	if err := caddy_config.ModuleSettings(*cfgPath, "cluster", &settings); err != nil {
		return err
	}
	settings.SetDefaults()
	if err := settings.Check(); err != nil {
		return err
	}
	dir := mesh.Dir(cfg.DataDirectory(*data))
	switch sub {
	case "remove":
		if len(pos) != 1 {
			return errors.New("cluster remove: NODE (name or id)\n" + clusterUsage)
		}
		// The roster is no part of schild.db, so the audit entry cannot share
		// a transaction with the change (contracts/audit.md section 4). The
		// store is opened first: when it cannot be, nothing is changed.
		st, err := store.Open(filepath.Join(cfg.DataDirectory(*data), "schild.db"))
		if err != nil {
			return fmt.Errorf("cluster remove: nothing was changed, the store for the audit entry does not open: %w", err)
		}
		defer st.Close()
		ctx := context.Background()
		al := outbox.ForStore(ctx, st, cfg.NodeName)
		e, err := mesh.Remove(dir, pos[0], now)
		if err != nil {
			return err
		}
		if err := al.Write(ctx, audit_log.AuditEntry{Action: "cluster.remove", Operation: "cli:cluster remove", Actor: audit_log.CLI(command_line.Account()), Subject: e.ID,
			Before: map[string]any{"name": e.Member.Name}}); err != nil {
			return fmt.Errorf("cluster remove: %s (%s) is no member any more; the change stands, but it is not in the audit log: %w", e.Member.Name, e.ID, err)
		}
		fmt.Fprintf(out, "%s (%s) is no member any more. On that node: cluster.enabled false, and delete its cluster directory before it is set up in a group again.\n", e.Member.Name, e.ID)
	case "drain":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		resp, err := host_commands.Call(ctx, cfg.DataDirectory(*data), host_commands.Request{Op: host_commands.OpDrain, HostUser: command_line.Account()})
		if err != nil {
			return fmt.Errorf("cluster drain: %w (does schild run here?)", err)
		}
		if !resp.OK {
			return errors.New("cluster drain: " + resp.Error)
		}
		host, _ := os.Hostname()
		fmt.Fprintln(out, drainMessage(&settings, cfg.NodeName, host))
	case "status":
		st, err := mesh.ReadStatus(dir, now)
		if err != nil {
			return err
		}
		printClusterStatus(out, st, settings.Enabled, now())
	default:
		return fmt.Errorf("cluster: unknown command %q\n%s", sub, clusterUsage)
	}
	return nil
}

// drainMessage is what `schild cluster drain` prints: the node by its name
// in the group, as the dashboard and `schild cluster status` name it.
func drainMessage(settings *config.ClusterConfig, nodeName, hostname string) string {
	return fmt.Sprintf("%s left traffic: /.schild/readyz answers 503. It stops in %s, running requests get %s to finish.", settings.MemberName(nodeName, hostname), settings.Drain.Delay(), settings.Drain.Grace())
}

func printClusterStatus(out io.Writer, st *mesh.Status, enabled bool, now time.Time) {
	fmt.Fprintf(out, "Group %s\n", st.Group)
	running := !st.Seen.IsZero() && now.Sub(st.Seen) < 10*time.Second
	switch {
	case !enabled:
		fmt.Fprintln(out, "cluster.enabled is false: this gateway runs alone.")
	case !running:
		fmt.Fprintln(out, "The node does not run (no sign of it in the last 10 s): contact times below are its last.")
	}
	printMembers(out, st, now)
	printClocks(out, st, now)
	// The class "blocks" of the first version is retired (ADR-0010): a block is
	// a record of the class incident_blocks and ends by a lift or by its
	// time. Which run is known to the running node, which writes the count.
	if running && st.Blocks >= 0 {
		fmt.Fprintf(out, "Blocks of the group that run: %d\n", st.Blocks)
	} else {
		fmt.Fprintf(out, "Blocks of the group: %d records held. How many run is shown while schild runs.\n", st.Records["incident_blocks"])
	}
	fmt.Fprintf(out, "Shared: %d settings, %d lists of who passes, %d lists of who signs in\n", st.Records["settings"], st.Records["access"], st.Records["logins"])
	if st.Replaced > 0 {
		fmt.Fprintf(out, "At its first sync this node took %d values of the group in place of its own; the own ones are kept in cluster.db, table replaced.\n", st.Replaced)
	}
	if running {
		fmt.Fprintf(out, "Since the start: %d records taken, %d refused, %d put off (clock or unknown origin), %d of a newer version unread\n",
			st.Counters["applied"], st.Counters["rejected"], st.Counters["deferred"], st.Counters["unread"])
	}
}

func printMembers(out io.Writer, st *mesh.Status, now time.Time) {
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return now.Sub(t).Round(time.Second).String() + " ago"
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NODE\tROLE\tADDRESS\tSTATE\tASKED\tWAS ASKED\tBEHIND\tID")
	for _, m := range st.Members {
		state := "ok"
		switch {
		case m.Removed:
			state = "removed"
		case m.Self:
			state = "this node"
		case m.Error != "":
			state = "unreachable"
		case m.OutOK.IsZero() || now.Sub(m.OutOK) > 15*time.Second:
			state = "no contact"
		}
		asked, was, behind := ago(m.OutOK), ago(m.InOK), fmt.Sprint(m.Behind)
		if m.Self || m.Removed {
			asked, was, behind = "-", "-", "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Member.Name, m.Member.Role, m.Member.Address, state, asked, was, behind, m.ID)
	}
	tw.Flush()
	for _, m := range st.Members {
		if m.Error != "" && !m.Removed {
			fmt.Fprintf(out, "%s: %s\n", m.Member.Name, m.Error)
		}
	}
}

func printClocks(out io.Writer, st *mesh.Status, now time.Time) {
	if !st.ClockOut.IsZero() && now.Sub(st.ClockOut) < 2*time.Minute {
		fmt.Fprintf(out, "Clock: this node left traffic (/.schild/readyz answers 503): its clock is a minute or more off the clocks of the other gateways, which agree with each other. It returns by itself when its clock is right (NTP).\n")
	}
	// A clock that is off: named from five seconds on, while the note of the
	// running node is fresh.
	for _, m := range st.Members {
		if m.Self || m.Removed || m.ClockAt.IsZero() || now.Sub(m.ClockAt) > 2*time.Minute {
			continue
		}
		d, word := m.Clock, "ahead of"
		if d < 0 {
			d, word = -d, "behind"
		}
		if d >= 5*time.Second {
			fmt.Fprintf(out, "Clock: %s is %s %s this node. The later change wins in a group and a record more than 60 s ahead is put off: set the clocks right (NTP).\n", m.Member.Name, d.Round(time.Second), word)
		}
	}
}
