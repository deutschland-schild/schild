package demo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"time"
)

// The listeners of demo/Caddyfile. They differ from those of `mise run //gateway:dev`, so both
// can run.
const (
	GatewayAddress   = "127.0.0.1:8480"
	DashboardAddress = "127.0.0.1:8488"
	metricsAddress   = "127.0.0.1:9481"
)

// Gateway is the program schild, running with demo/Caddyfile.
type Gateway struct {
	program, caddyfile string
	logFile            string
	process            *exec.Cmd
	ended              chan struct{} // closed when the process has ended
}

// StartGateway starts schild and returns when it takes requests. What it logs goes to logFile.
func StartGateway(ctx context.Context, program, caddyfile, logFile string) (*Gateway, error) {
	for _, address := range []string{GatewayAddress, DashboardAddress, metricsAddress} {
		l, err := net.Listen("tcp", address)
		if err != nil {
			return nil, fmt.Errorf("%s is taken, does another demo run? %w", address, err)
		}
		l.Close()
	}
	log, err := os.Create(logFile) //nolint:gosec // the path is a flag of this program
	if err != nil {
		return nil, err
	}
	defer log.Close() // the process has its own handle
	g := &Gateway{program: program, caddyfile: caddyfile, logFile: logFile, ended: make(chan struct{})}
	g.process = exec.Command(program, "run", "--config", caddyfile) //nolint:gosec // the program is a flag of this one
	g.process.Stdout, g.process.Stderr = log, log
	// Ctrl-C in a terminal reaches every process of the group. In its own group schild ends when
	// Stop says so, after the last request.
	g.process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := g.process.Start(); err != nil {
		return nil, err
	}
	go func() {
		_ = g.process.Wait()
		close(g.ended)
	}()
	if err := g.waitUntilReady(ctx); err != nil {
		g.Stop()
		return nil, err
	}
	return g, nil
}

func (g *Gateway) waitUntilReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for !answers(GatewayAddress) || !answers(DashboardAddress) {
		select {
		case <-g.ended:
			return fmt.Errorf("schild ended at its start, see %s:\n%s", g.logFile, g.lastLogLines())
		case <-ctx.Done():
			return fmt.Errorf("schild is not ready, see %s: %w", g.logFile, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
	return nil
}

func answers(address string) bool {
	c, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (g *Gateway) lastLogLines() []byte {
	log, _ := os.ReadFile(g.logFile)
	lines := bytes.Split(bytes.TrimSpace(log), []byte("\n"))
	return bytes.Join(lines[max(0, len(lines)-3):], []byte("\n"))
}

// Ended is closed when schild has ended.
func (g *Gateway) Ended() <-chan struct{} { return g.ended }

// Stop ends schild and waits for it, so that it stores what it has counted.
func (g *Gateway) Stop() {
	_ = g.process.Process.Signal(syscall.SIGTERM)
	select {
	case <-g.ended:
	case <-time.After(30 * time.Second):
		_ = g.process.Process.Kill()
		<-g.ended
	}
}

var setupCodeLine = regexp.MustCompile(`(?m)^one-time setup code: (\S+)$`)

// SetupCode asks the running schild for the code that sets the first password. There is none
// once a password is set. Caddy binds its admin unix socket right after the HTTP and dashboard
// listeners start, so SetupCode retries briefly while the socket is still coming up.
func (g *Gateway) SetupCode(ctx context.Context) (string, error) {
	deadline := time.Now().Add(15 * time.Second)
	for {
		out, err := exec.CommandContext(ctx, g.program, "dashboard", "setup-code", "--config", g.caddyfile).CombinedOutput() //nolint:gosec // as in StartGateway
		if err == nil {
			match := setupCodeLine.FindSubmatch(out)
			if match == nil {
				return "", errors.New("schild dashboard setup-code shows no code")
			}
			return string(match[1]), nil
		}
		if !bytes.Contains(out, []byte("no running schild answers on")) || time.Now().After(deadline) {
			return "", fmt.Errorf("schild dashboard setup-code: %w: %s", err, out)
		}
		select {
		case <-g.ended:
			return "", fmt.Errorf("schild ended before setup-code: %w: %s", err, out)
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
