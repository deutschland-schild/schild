package impl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// StatusCommand is `schild status`.
var StatusCommand = command_line.Command{
	Name: "status", Short: "Shows profile, backend, allowlist and health",
	Long: `  schild status [--config FILE]
      show profile, Caddyfile, allowlist and health; says when settings
      saved in the dashboard no longer fit the configuration`,
	Run: runStatus,
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Caddyfile of schild (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or data_dir)")
	_ = fs.Parse(args)
	cfg, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	allowed, err := allowlistInConfig(*cfgPath)
	if err != nil {
		return err
	}
	listener, err := dashboardListener(*cfgPath)
	if err != nil {
		return err
	}
	metrics, err := metricsListener(*cfgPath)
	if err != nil {
		return err
	}
	st, dir, err := openStore(*cfgPath, *data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	dropped := preflight.DroppedSettings(ctx, st, caddymodule.Modules(), *cfgPath)
	fmt.Fprintln(os.Stdout, buildinfo.String())
	if cfg.Profile == "test" {
		fmt.Fprintf(os.Stdout, "profile:         test (nothing is blocked)\n")
	} else {
		fmt.Fprintf(os.Stdout, "profile:         %s\n", cfg.Profile)
	}
	if caddyfile := caddy_config.CaddyfileAt(*cfgPath); caddyfile != "" {
		fmt.Fprintf(os.Stdout, "caddyfile:       %s\n", caddyfile)
	}
	fmt.Fprintf(os.Stdout, "data dir:        %s (%.1f MB)\n", dir, float64(st.SizeBytes())/(1<<20))
	es, _ := st.ListAllow(ctx)
	fmt.Fprintf(os.Stdout, "allowlist:       %d stored + %d in the config\n", len(es), allowed)
	type statusListener struct {
		name        string
		addr        string
		display     string
		tlsCertFile string
	}
	dashTLS := listener.TLS()
	dashCert := ""
	if dashTLS {
		dashCert = listener.CertFile
	}
	var statusListeners []statusListener
	if listener.Address != "" { // "": a build without the dashboard
		statusListeners = append(statusListeners, statusListener{name: "dashboard", addr: listener.Address, display: dashboard.URL(listener.Address, dashTLS), tlsCertFile: dashCert})
	}
	if metrics != "" {
		statusListeners = append(statusListeners, statusListener{name: "metrics", addr: metrics, display: metrics})
	}
	if cfg.HealthListen != "" {
		statusListeners = append(statusListeners, statusListener{name: "health", addr: cfg.HealthListen, display: cfg.HealthListen})
	}
	for _, p := range statusListeners {
		state := probeReady(p.addr, p.tlsCertFile)
		fmt.Fprintf(os.Stdout, "%-16s %s %s\n", p.name+":", p.display, state)
	}
	for _, n := range dropped {
		fmt.Fprintf(os.Stdout, "WARNING:         %s\n", n)
	}
	return nil
}

// allowlistInConfig counts the own addresses in the config, 0 in a build without the
// allowlist.
func allowlistInConfig(cfgPath string) (int, error) {
	for _, m := range caddymodule.Modules() {
		if m, ok := m.(allowlist.CountsConfigEntries); ok {
			return m.CountConfigEntries(cfgPath)
		}
	}
	return 0, nil
}

// dashboardListener is where the dashboard listens by the config at path, without an address
// in a build without it.
func dashboardListener(path string) (dashboard.Listener, error) {
	for _, m := range caddymodule.Modules() {
		if m, ok := m.(dashboard.ReadsListener); ok {
			return m.ReadListener(path)
		}
	}
	return dashboard.Listener{}, nil
}

// metricsListener is the address of the metrics by the config at path, "" in a build without
// them.
func metricsListener(path string) (string, error) {
	loaded, err := caddy_config.LoadModules(path)
	if err != nil {
		return "", err
	}
	if m, ok := loaded["schild.metrics"].(modules.ProvidesOwnListener); ok {
		return m.OwnListener().Address, nil
	}
	return "", nil
}

// statusTLSConfig builds a verified TLS 1.3 client config for the local
// /readyz probe using the configured serving certificate file as trust anchor
// and picking ServerName from the certificate's SANs (first DNS SAN, else
// first IP SAN).
func statusTLSConfig(certFile string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", certFile, err)
	}
	var leaf *x509.Certificate
	rest := pemBytes
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", certFile, err)
		}
		leaf = c
		break
	}
	if leaf == nil {
		return nil, fmt.Errorf("no certificate found in %s", certFile)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificate in %s", certFile)
	}
	var serverName string
	switch {
	case len(leaf.DNSNames) > 0:
		serverName = leaf.DNSNames[0]
	case len(leaf.IPAddresses) > 0:
		serverName = leaf.IPAddresses[0].String()
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: serverName,
	}, nil
}

// probeReady asks the listener's /readyz endpoint and returns its HTTP status
// or a human-readable error state without aborting `schild status`.
func probeReady(addr, tlsCertFile string) string {
	c := &http.Client{Timeout: 2 * time.Second}
	if tlsCertFile != "" {
		tc, err := statusTLSConfig(tlsCertFile)
		if err != nil {
			return fmt.Sprintf("tls error: %v", err)
		}
		c.Transport = &http.Transport{TLSClientConfig: tc}
	}
	resp, err := c.Get(readyURLWithScheme(addr, tlsCertFile != ""))
	if err != nil {
		if tlsCertFile != "" {
			return fmt.Sprintf("not reachable (%v)", err)
		}
		return "not reachable (is schild running?)"
	}
	defer resp.Body.Close()
	return resp.Status
}

// readyURL is the /readyz URL of a listen address as seen from this host: a
// wildcard or empty host (":9101", "0.0.0.0:9101", "[::]:9101") is asked on
// loopback.
func readyURL(addr string) string { return readyURLWithScheme(addr, false) }

func readyURLWithScheme(addr string, tlsOn bool) string {
	scheme := "http://"
	if tlsOn {
		scheme = "https://"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return scheme + addr + "/readyz"
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return scheme + net.JoinHostPort(host, port) + "/readyz"
}

func openStore(cfgPath, data string) (*store.Store, string, error) {
	cfg, err := caddy_config.LoadSettings(cfgPath)
	if err != nil {
		return nil, "", err
	}
	dir := cfg.DataDirectory(data)
	st, err := store.Open(filepath.Join(dir, "schild.db"))
	return st, dir, err
}
