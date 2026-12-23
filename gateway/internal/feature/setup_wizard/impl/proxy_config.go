package impl

import (
	"fmt"
	"io"
	"net/url"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
)

// Defaults of `schild init`.
const (
	defaultUpstream  = "http://127.0.0.1:3000"
	fallbackNodeName = "schild-1"
)

// proxyTemplate is the file `schild init` writes. Four keys are enough;
// everything else has a default.
const proxyTemplate = `# schild.yaml of the Schild Gateway, written by "schild init".
# schild listens on 127.0.0.1:8080 and passes every request on to your
# application (upstream.url). Check the file with: schild preflight
#
# Changes to this file take effect after a restart of schild.
# All keys: https://deutschland-schild.de/doku
config_version: 0

# Every rule repository has its own switch: off, detect (record only) or
# block. By default the OWASP CRS and your own rules block, CrowdSec rules
# only detect. For a careful start with a sensitive application, let the
# CRS only detect for a few days and switch it to block in the dashboard:
#
# rules:
#   crs:
#     state: detect

# The name of this gateway in the dashboard and in the logs
# (lowercase letters, digits and "-"). In quotes, so that a name of
# digits or a word such as "on" stays a text.
node_name: %q

upstream:
  # Your application, as schild reaches it.
  url: %q

listen:
  # Your web server sends the requests of your visitors here. Only this
  # machine reaches it; write "0.0.0.0:8080" only when the web server in
  # front runs on another machine, and close the port to everyone else.
  proxy: "127.0.0.1:8080"
  # dashboard: "127.0.0.1:8788"  # this server only; reach it with ssh -L

# The server check: schild shows the reports of "schild check" under "Server"
# in the dashboard. The check runs on the host and reads only; set it up
# once with: sudo schild check install   (docs: "Server-Check einrichten")
host_check: {}

# Defaults you may want to change (remove the "#" of a whole block):
#
# dashboard:
#   allowed_hosts: []            # further host names of the dashboard
#
# storage:
#   path: /var/lib/schild        # events, settings, metrics
`

// proxyConfig renders the starter config and validates it with the checks
// of `schild preflight`: the contract validation of schild.yaml, the rule
// for host agents and the key check.
func proxyConfig(upstream, nodeName string) ([]byte, error) {
	if !nodeNameRe.MatchString(nodeName) {
		return nil, fmt.Errorf("--node-name %q: lowercase letters, digits and \"-\", at most 63 characters, not starting with \"-\"", nodeName)
	}
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--upstream %q: an http:// or https:// URL of your application, e.g. %s", upstream, defaultUpstream)
	}
	b := fmt.Appendf(nil, proxyTemplate, nodeName, upstream)
	cfg, err := config.ParseSite(b)
	if err != nil {
		return nil, fmt.Errorf("the starter config would not be valid: %w", err)
	}
	if err := config_file.CheckHostAgents(cfg, func(string) string { return "" }); err != nil {
		return nil, err
	}
	if err := preflight.Site(cfg).Err(); err != nil {
		return nil, err
	}
	return b, nil
}

func writeProxyConfig(w io.Writer, path, upstream, nodeName string, force bool, hostname func() (string, error)) error {
	if nodeName == "" {
		nodeName = defaultNodeName(hostname)
	}
	b, err := proxyConfig(upstream, nodeName)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := writeConfig(path, b, force); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	run := "schild run"
	if path != config.SitePathDefault {
		run += " --config " + path
	}
	fmt.Fprintf(w, "wrote %s (upstream %s, node_name %s)\n", path, upstream, nodeName)
	fmt.Fprintf(w, "1. start:      %s   (or: systemctl enable --now schild)\n", run)
	fmt.Fprintln(w, "2. dashboard:  http://127.0.0.1:8788 on this server; from your machine: ssh -N -L 8788:127.0.0.1:8788 you@this-server")
	fmt.Fprintln(w, "3. setup code: in the start log (setup_code), or: schild dashboard setup-code")
	fmt.Fprintln(w, "4. server check (optional): sudo schild check install")
	return nil
}
