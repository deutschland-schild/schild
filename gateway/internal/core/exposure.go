package core

import (
	"log/slog"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// MetricsExposedMsg warns when listen.metrics binds a non-loopback address (ADR-0007).
const MetricsExposedMsg = "metrics listener is not on loopback: /metrics is unauthenticated and exposes operational metadata. Bind listen.metrics to 127.0.0.1 or restrict the port to an internal/VPN network"

// WarnMetricsExposed warns at start when listen.metrics listens beyond loopback.
func WarnMetricsExposed(log *slog.Logger, cfg *config.Site) {
	if cfg.Listen.Metrics != "" && !listenaddr.Loopback(cfg.Listen.Metrics) {
		log.Warn(MetricsExposedMsg, "listen", cfg.Listen.Metrics)
	}
}
