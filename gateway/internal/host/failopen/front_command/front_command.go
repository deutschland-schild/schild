// Package front_command is `schild front`: it runs the front proxy of package failopen. It is a
// package of its own so that the proxy itself knows nothing of commands and the store.
package front_command

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/host/failopen"
	"github.com/deutschland-schild/schild/gateway/internal/lib/process_log"
)

// FrontCommand is `schild front`.
var FrontCommand = command_line.Command{
	Name: "front", Short: "Runs a front proxy that fails open",
	Long: `  schild front --listen ADDR --schild URL --app URL [--timeout 30s] [--access-dir /var/lib/schild] [--no-access-lock]
      front proxy: fail-open only on connection refused, 503 on timeout;
      never fail-open while an access lock is in force or the front cannot
      read schild's lock file below --access-dir (mount the storage read-only)`,
	Run: runFront,
}

func runFront(args []string) error {
	fs := flag.NewFlagSet("front", flag.ExitOnError)
	listen := fs.String("listen", ":80", "listen address")
	schild := fs.String("schild", "http://127.0.0.1:8080", "schild proxy URL")
	appURL := fs.String("app", "", "application URL (used only when schild refuses connections)")
	timeout := fs.Duration("timeout", 30*time.Second, "wait for schild's response headers; on timeout answer 503")
	accessDir := fs.String("access-dir", failopen.DefaultAccessDir, "schild's storage path (mount it read-only): never fail open while an access lock is in force or its state is unknown")
	noLock := fs.Bool("no-access-lock", false, "fail open without reading the access lock state (only for gateways that never use access locks)")
	_ = fs.Parse(args)
	if *appURL == "" {
		return errors.New("front: --app URL")
	}
	log := process_log.Logger("schild").With("component", "schild-front")
	f, err := failopen.New(*schild, *appURL, *timeout, log)
	if err != nil {
		return err
	}
	f.AccessDir, f.NoAccessLock = *accessDir, *noLock
	srv := f.Server(*listen)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	go ratelog.Default.Run(ctx) // tail of rate-limited warnings (ADR-0011 section 5)
	log.Info("front proxy running", "listen", *listen, "schild", *schild, "app", *appURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
