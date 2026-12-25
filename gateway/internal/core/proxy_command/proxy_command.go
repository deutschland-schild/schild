// Package proxy_command is `schild proxy`: the gateway in front of one application, without a
// config of the operator. It writes a Caddyfile and runs that, so there is no second way to
// start, and whoever needs more takes the file over as his own.
package proxy_command

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// ProxyCommand is only the help: Prepare turns the call into `schild run` before Caddy sees it.
var ProxyCommand = command_line.Command{
	Name: "proxy", Short: "Runs schild in front of one application, without a config",
	Long: `  schild proxy --upstream URL [--listen ADDRESS]
      write a Caddyfile for one application and run it. A web server on
      the same machine terminates TLS in front of schild. The file lies in
      the data directory: copy it to /etc/schild/Caddyfile and use
      schild run as soon as you want to change more`,
	Run: func([]string) error { return errors.New("proxy: schild proxy starts before the other commands") },
}

// defaultListen is only reached from this machine.
const defaultListen = "127.0.0.1:8080"

// Prepare writes the Caddyfile for the flags args of `schild proxy`, and returns its path.
func Prepare(args []string, getenv func(string) string) (path string, err error) {
	flags := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := flags.String("listen", defaultListen, "address schild listens on")
	upstream := flags.String("upstream", "", "URL of your application, as schild reaches it")
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	if flags.NArg() > 0 {
		return "", fmt.Errorf("proxy: %q is no flag", flags.Arg(0))
	}
	text, err := Caddyfile(Options{Listen: *listen, Upstream: *upstream, LogLevel: getenv("SCHILD_LOG_LEVEL"),
		CaddyLogLevel: getenv("SCHILD_CADDY_LOG_LEVEL"), LogFormat: getenv("SCHILD_LOG_FORMAT")})
	if err != nil {
		return "", err
	}
	var settings gateway_settings.GatewaySettings
	settings.SetDefaults()
	dir := filepath.Join(settings.DataDirectory(""), "proxy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("proxy: %w", err)
	}
	path = filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", fmt.Errorf("proxy: %w", err)
	}
	return path, nil
}

// Options of the Caddyfile for one application.
type Options struct {
	Listen   string // host:port, or :port for every address
	Upstream string // http(s)://host[:port]
	// LogLevel is for schild, CaddyLogLevel for Caddy, which says little by default.
	LogLevel, CaddyLogLevel string
	LogFormat               string // json or text
}

var caddyfile = template.Must(template.New("Caddyfile").Parse(`# Written by schild proxy at every start.
{
	# TLS ends in front of schild.
	auto_https off
	servers {
		protocols h1
		timeouts {
			read_header 10s
			read_body 5m
			idle 2m
		}
		max_header_size 1MiB
		# The web server on this machine names the visitor in X-Forwarded-For.
		trusted_proxies static 127.0.0.1/32 ::1/128
	}
	log {
		output stderr
		format {{.LogFormat}}
		level {{.CaddyLogLevel}}
		exclude schild
	}
	log schild {
		output stderr
		format {{.LogFormat}}
		level {{.LogLevel}}
		include schild
	}
	schild {
		hot_path {
			expose_server_headers on
		}
		bots {
			robots_upstream {{.Upstream}}
		}
	}
}

http://:{{.Port}} {
{{- if .Host}}
	bind {{.Host}}
{{- end}}
	schild
	reverse_proxy {{.Upstream}} {
		header_up Host {host}
		transport http {
			dial_timeout 5s
			response_header_timeout 30s
		}
	}
}
`))

// Caddyfile is the config for one application behind schild.
func Caddyfile(o Options) (string, error) {
	upstream, err := url.Parse(o.Upstream)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" || strings.ContainsAny(o.Upstream, " \t\n\"`{}") {
		return "", fmt.Errorf("proxy: --upstream %q: an http:// or https:// URL of your application, e.g. http://127.0.0.1:3000", o.Upstream)
	}
	if strings.Trim(upstream.Path, "/") != "" || upstream.RawQuery != "" || upstream.User != nil {
		return "", fmt.Errorf("proxy: --upstream %q: only the scheme, the host and the port", o.Upstream)
	}
	host, port, err := net.SplitHostPort(o.Listen)
	if err != nil || port == "" || strings.ContainsAny(o.Listen, " \t\n\"`{}") {
		return "", fmt.Errorf("proxy: --listen %q: an address such as 127.0.0.1:8080", o.Listen)
	}
	format := "json"
	if o.LogFormat == "text" {
		format = "console"
	}
	var text strings.Builder
	err = caddyfile.Execute(&text, map[string]string{
		"Upstream": upstream.Scheme + "://" + upstream.Host, "Host": host, "Port": port, "LogFormat": format,
		"LogLevel": level(o.LogLevel, "INFO"), "CaddyLogLevel": level(o.CaddyLogLevel, "WARN"),
	})
	return text.String(), err
}

// level is the level of a log, unset for a text that is none.
func level(text, unset string) string {
	switch text = strings.ToUpper(cmp.Or(text, unset)); text {
	case "DEBUG", "INFO", "WARN", "ERROR":
		return text
	}
	return unset
}
