package internal

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

const defaultUpstream = "http://127.0.0.1:3000"

// proxyTemplate is the file `schild init` writes. Everything it does not name has a default.
const proxyTemplate = `# Caddyfile of the Schild Gateway, written by "schild init".
# schild listens on 127.0.0.1:8080 and passes every request on to your
# application (reverse_proxy). Check the file with: schild preflight
#
# Changes take effect with: schild reload
# All settings: https://deutschland-schild.de/doku
{
	# TLS ends in your web server, in front of schild.
	auto_https off

	servers {
		# Your web server on this machine names the visitor in X-Forwarded-For.
		# schild believes that header only from the addresses here.
		trusted_proxies static 127.0.0.1/32 ::1/128
	}

	schild {
		# The name of this gateway in the dashboard and in the logs
		# (lowercase letters, digits and "-").
		node_name %s

		# Every rule repository has its own switch: off, detect (record only)
		# or block. By default the OWASP CRS and your own rules block, CrowdSec
		# rules only detect. For a careful start with a sensitive application,
		# switch the CRS to detect in the dashboard ("Regeln") for a few days,
		# then to block. What you set here is fixed, the dashboard shows it.

		# data_dir /var/lib/schild     # events, settings, metrics
	}
}

# Your web server sends the requests of your visitors here. Only this
# machine reaches it. Leave out "bind" only when the web server in front runs
# on another machine, name that one in trusted_proxies, and close the port to
# everyone else.
http://:8080 {
	bind 127.0.0.1
	schild
	reverse_proxy %s%s
}

# The server check: schild shows the reports of "schild check" under "Server"
# in the dashboard. The check runs on the host and reads only; set it up
# once with: sudo schild check install   (docs: "Server-Check einrichten")
`

// keepHost: Caddy would send the name of an https backend in place of that of the website.
const keepHost = ` {
		header_up Host {host}
	}`

// proxyConfig renders the starter config and validates it with the checks
// of `schild preflight`.
func proxyConfig(path, upstream, nodeName string) ([]byte, error) {
	if err := checkNodeName(nodeName); err != nil {
		return nil, err
	}
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.Trim(u.Path, "/") != "" || strings.ContainsAny(upstream, " \t\n\"`{}") {
		return nil, fmt.Errorf("--upstream %q: an http:// or https:// URL of your application, e.g. %s", upstream, defaultUpstream)
	}
	options := ""
	if u.Scheme == "https" {
		options = keepHost
	}
	text := fmt.Appendf(nil, proxyTemplate, nodeName, u.Scheme+"://"+u.Host, options)
	if _, err := caddy_config.ParseSettings(path, text); err != nil {
		return nil, fmt.Errorf("the starter config would not be valid: %w", err)
	}
	return text, preflight.Gateway().Err()
}

func writeProxyConfig(w io.Writer, path, upstream, nodeName string, force bool, hostname func() (string, error)) error {
	if nodeName == "" {
		nodeName = defaultNodeName(hostname)
	}
	b, err := proxyConfig(path, upstream, nodeName)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := writeConfig(path, b, force); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	run := "schild run"
	if path != gateway_settings.DefaultConfigPath {
		run += " --config " + path
	}
	fmt.Fprintf(w, "wrote %s (upstream %s, node_name %s)\n", path, upstream, nodeName)
	fmt.Fprintf(w, "1. start:      %s   (or: systemctl enable --now schild)\n", run)
	fmt.Fprintln(w, "2. dashboard:  http://127.0.0.1:8788 on this server; from your machine: ssh -N -L 8788:127.0.0.1:8788 you@this-server")
	fmt.Fprintln(w, "3. setup code: in the start log (setup_code), or: schild dashboard setup-code")
	fmt.Fprintln(w, "4. server check (optional): sudo schild check install")
	return nil
}
