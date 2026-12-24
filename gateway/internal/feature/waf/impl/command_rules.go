package impl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// RulesCommand is `schild rules`.
var RulesCommand = command_line.Command{
	Name:  "rules",
	Short: "Loads the rules of a repository again",
	Long: `  schild rules sync local|crowdsec [--config FILE] [--data DIR]
      host only: local loads rules.d again without a restart (SIGHUP does
      the same), crowdsec checks the hub now; a set that does not build
      leaves the running rules in place
  schild rules reset crowdsec [--config FILE] [--data DIR]
      host only: back to the crowdsec rules of the image, through the
      running gateway's control path or directly while schild is stopped`,
	Run: runRulesCommand,
}

const rulesUsage = `schild rules sync local|crowdsec [--config FILE] [--data DIR]
schild rules reset crowdsec [--config FILE] [--data DIR]

Host only. The rule repositories of the gateway: crs (OWASP CRS), crowdsec
(CrowdSec Hub virtual patches) and local (the files of its directory, /etc/schild/rules.d).

sync local      loads the files again and runs them without a restart. The
                new set is compiled in full next to the running one, requests
                go on while it builds, and requests in flight end with the
                rules they started with. A file that does not build, or a rule
                id in the range of another repository, leaves the running rules
                in place and the command fails with the reason. SIGHUP to the
                gateway does the same, with the result in the log.
sync crowdsec   checks the CrowdSec Hub for new rules now.
reset crowdsec  goes back to the crowdsec rules of the image: drops the stored
                set and, while schild runs, runs the image's rules at once
                (recorded as schild.rule.repository_updated.v1, outcome reset).
                The state of the repository stays; updates go on afterwards.
                While schild is stopped it drops the stored set directly.

Every command but reset while stopped goes through the gateway's local control
path, so schild has to run. The dashboard and the agent API offer the same.

Exit codes: 0 done, 1 error or refused, 2 usage.
`

func runRulesCommand(args []string) error {
	var op string
	var repo rules.Repository
	if len(args) >= 2 {
		op = args[0]
		repo, _ = rules.ParseRepository(args[1]) // none: neither of the two below
	}
	if !(op == "sync" && (repo == rules.RepoLocal || repo == rules.RepoCrowdsec) || op == "reset" && repo == rules.RepoCrowdsec) {
		fmt.Fprint(os.Stderr, rulesUsage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("rules "+op, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, rulesUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	if pos := command_line.ParseInterleaved(fs, args[2:]); len(pos) > 0 {
		fs.Usage()
		os.Exit(2)
	}
	cfg, _, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	account := command_line.Account()
	if op == "reset" {
		return resetCrowdsec(ctx, cfg.NodeName, caddy_config.DataDir(cfg, *data), account, os.Stdout)
	}
	return syncRules(ctx, caddy_config.DataDir(cfg, *data), repo, account, os.Stdout)
}

// syncRules asks the running gateway of the data directory dir to sync a
// repository. The gateway writes the audit entry with account as the actor.
func syncRules(ctx context.Context, dir string, repo rules.Repository, account string, w io.Writer) error {
	resp, err := host_commands.Call(ctx, dir, host_commands.Request{Op: host_commands.OpRulesSync, Repository: repo.String(), HostUser: account})
	switch {
	case errors.Is(err, host_commands.ErrUnavailable):
		return errors.New("rules sync: schild does not answer on its control path; nothing was changed, a stopped gateway loads its rules at its next start")
	case err != nil:
		return fmt.Errorf("rules sync: %w", err)
	case resp.Stands:
		return fmt.Errorf("rules sync: the %s rules are synced and run (%d rules), but the change is not in the audit log: %s", repo, resp.RulesLoaded, resp.Error)
	case !resp.OK:
		return fmt.Errorf("rules sync: refused, the running rules stay: %s", resp.Error)
	case resp.Unchanged:
		fmt.Fprintf(w, "%s rules unchanged: %d rules\n", repo, resp.RulesLoaded)
	default:
		fmt.Fprintf(w, "%s rules synced: %d rules\n", repo, resp.RulesLoaded)
	}
	return nil
}

// resetCrowdsec resets the crowdsec rules of the data directory dir: through
// the running gateway's control path when one answers, else directly in the
// store while holding the gateway lock. With a running gateway that does not
// answer it changes nothing. The audit entry names account as the actor.
func resetCrowdsec(ctx context.Context, node, dir, account string, w io.Writer) error {
	resp, err := host_commands.Call(ctx, dir, host_commands.Request{Op: host_commands.OpRulesReset, Repository: rules.RepoCrowdsec.String(), HostUser: account})
	switch {
	case err == nil && resp.OK:
		fmt.Fprintf(w, "crowdsec rules reset through the running schild: %d rules of set %s\n", resp.RulesLoaded, resp.SetSource)
		return nil
	case err == nil && resp.Stands:
		return fmt.Errorf("rules reset: the crowdsec rules are reset (%d rules of set %s), but the change is not in the audit log: %s", resp.RulesLoaded, resp.SetSource, resp.Error)
	case err == nil:
		return fmt.Errorf("rules reset: the running schild refused: %s", resp.Error)
	case !errors.Is(err, host_commands.ErrUnavailable):
		return fmt.Errorf("rules reset: %w (the reset may or may not have happened; run the command again)", err)
	}
	db := filepath.Join(dir, "schild.db")
	if _, err := os.Stat(db); err != nil {
		return fmt.Errorf("rules reset: no store at %s (check --config, --data or SCHILD_DATA_DIR): %w", db, err)
	}
	release, err := host_commands.Lock(dir)
	if errors.Is(err, host_commands.ErrLocked) {
		return fmt.Errorf("rules reset: refused: schild is running (it holds %s), but its control path %s does not answer; nothing was changed",
			host_commands.LockPath(dir), host_commands.SocketPath(dir))
	}
	if err != nil {
		return fmt.Errorf("rules reset: gateway lock: %w", err)
	}
	defer release()
	st, err := store.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()
	// The stored set and its audit entry go in one transaction. Without a
	// stored set the image's rules run already: nothing changes, no entry.
	err = outbox.ForStore(ctx, st, node).Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		_, err := st.Get(ctx, crowdsec.StoreKey)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := st.Delete(ctx, crowdsec.StoreKey); err != nil {
			return err
		}
		rec.Add(audit_log.AuditEntry{Action: "rule_repository.reset", Operation: "cli:rules reset", Actor: audit_log.CLI(account), Subject: rules.RepoCrowdsec.String(),
			Before: map[string]any{"set": crowdsec.SetStored}, After: map[string]any{"set": crowdsec.SetImage}})
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "crowdsec rules reset directly in the store (schild is stopped): the next start runs the image's rules")
	return nil
}
