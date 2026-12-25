//go:build !release

package apptest

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/config_text"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/proxy_command"
)

// CaddyfilePath is the config of the gateway, with its settings and the websites.
func (h *Harness) CaddyfilePath() string { return filepath.Join(h.Dir, "Caddyfile") }

// writeFirstCaddyfile writes the config of the first start and returns its path.
func (h *Harness) writeFirstCaddyfile(o Options) string {
	text := h.oneWebsite()
	if o.Caddyfile != "" {
		h.IngressAddr = FreeAddr(h.T)
		text = h.withAddresses(o.Caddyfile)
		if o.SentCaddyfile != "" {
			sent := SentCaddyfilePath(h.Settings.DataDir)
			if err := os.MkdirAll(filepath.Dir(sent), 0o700); err != nil {
				h.T.Fatal(err)
			}
			if err := os.WriteFile(sent, []byte(h.withSettings(h.withAddresses(o.SentCaddyfile))), 0o600); err != nil {
				h.T.Fatal(err)
			}
		}
	}
	h.writeCaddyfile(text)
	return h.CaddyfilePath()
}

func (h *Harness) withAddresses(text string) string {
	_, port, _ := net.SplitHostPort(h.IngressAddr)
	return strings.NewReplacer("{backend}", strings.TrimPrefix(h.Backend.URL, "http://"), "{port}", port).Replace(text)
}

var schildOption = regexp.MustCompile(`(?s)\n\tschild \{.*?\n\t\}\n`)

// oneWebsite is the Caddyfile of `schild proxy` for the backend. Its settings are among those
// the harness sets itself.
func (h *Harness) oneWebsite() string {
	listen := h.ProxyAddr
	if strings.HasSuffix(listen, ":0") {
		listen = "127.0.0.1:8080" // without Listeners nothing opens it
	}
	text, err := proxy_command.Caddyfile(proxy_command.Options{Listen: listen, Upstream: h.Backend.URL, LogLevel: "ERROR", CaddyLogLevel: "ERROR"})
	if err != nil {
		h.T.Fatal(err)
	}
	return schildOption.ReplaceAllString(text, "\n")
}

// writeCaddyfile writes the Caddyfile text with the settings of the harness.
func (h *Harness) writeCaddyfile(text string) {
	h.T.Helper()
	if err := os.WriteFile(h.CaddyfilePath(), []byte(h.withSettings(text)), 0o600); err != nil {
		h.T.Fatal(err)
	}
}

func (h *Harness) withSettings(text string) string {
	h.T.Helper()
	settings, err := json.Marshal(h.Settings)
	if err != nil {
		h.T.Fatal(err)
	}
	options, err := config_text.SchildOption(string(settings), h.AllModuleSettings())
	if err != nil {
		h.T.Fatal(err)
	}
	if text = config_text.WithoutGlobalOptions(text); !strings.Contains(text, "\tservers") {
		options += config_text.ProxiesOnThisMachine
	}
	return config_text.WithGlobalOptions(text, options)
}

// adapted is the config of Caddy that `--adapter schild` makes of the Caddyfile at path.
func adapted(path string) ([]byte, []caddyconfig.Warning, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return caddyconfig.GetAdapter("schild").Adapt(body, map[string]any{"filename": path})
}

// CheckedCaddyfile is the Caddyfile at path as the adapter gives it to a gateway, for
// core.NewGateway.
func CheckedCaddyfile(path string) (*caddy_config.Caddyfile, error) {
	cfgJSON, _, err := adapted(path)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Apps struct {
			Schild struct {
				Caddyfile *caddy_config.Caddyfile `json:"caddyfile"`
			} `json:"schild"`
		} `json:"apps"`
	}
	err = json.Unmarshal(cfgJSON, &cfg)
	return cfg.Apps.Schild.Caddyfile, err
}

// Reload is `schild reload`: the adapter reads the Caddyfile again, and Caddy loads the config.
// The websites are those in the file, the settings those of the harness (Settings,
// ModuleSettings).
func (h *Harness) Reload() (warnings []string, err error) {
	text, err := os.ReadFile(h.CaddyfilePath())
	if err != nil {
		return nil, err
	}
	h.writeCaddyfile(string(text))
	cfg, said, err := adapted(h.CaddyfilePath())
	for _, w := range said {
		warnings = append(warnings, w.Message)
	}
	if err != nil {
		return warnings, err
	}
	return warnings, caddy.Load(cfg, true)
}
