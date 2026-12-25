package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// PreflightChecks says who reaches the listener.
func PreflightChecks() preflight.Checks {
	return preflight.Checks{Addresses: func(configPath string) ([]string, error) {
		var settings config.MetricsConfig
		if err := caddy_config.ModuleSettings(configPath, "metrics", &settings); err != nil {
			return nil, err
		}
		settings.SetDefaults()
		if err := settings.Check(); err != nil {
			return nil, err
		}
		return []string{listenaddr.PreflightLine("metrics", settings.Listen, "")}, CheckListener(settings.Listen)
	}}
}
