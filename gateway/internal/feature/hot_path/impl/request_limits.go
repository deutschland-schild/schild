package impl

import (
	"log/slog"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
)

// bodyLimits resolves the body and waiting-request limits from the config and the memory
// limit, and logs them.
func bodyLimits(cfg *config.Site, mem memlimit.Result, log *slog.Logger) (bodylimit.Limits, bodylimit.RequestLimits) {
	bodyLimits := bodylimit.Limits{MaxPerClient: cfg.WAF.Body.MaxPerClient, MaxPerNetwork: cfg.WAF.Body.MaxPerNetwork,
		MaxInFlight: bodylimit.InFlightLimit(cfg.WAF.Body.MaxInFlight, bodyMemory(mem)), MaxInFlightBytes: cfg.WAF.Body.MaxInFlightBytes,
		MaxWaitingBytesPerClient: cfg.WAF.Body.MaxWaitingBytesPerClient, MaxWaitingBytesPerNetwork: cfg.WAF.Body.MaxWaitingBytesPerNetwork,
		MaxWaitingBytes:  bodylimit.WaitingLimit(cfg.WAF.Body.MaxWaitingBytes, bodyMemory(mem)),
		MaxLargeInFlight: bodylimit.LargeInFlightLimit(cfg.WAF.Body.MaxLargeInFlight, bodyMemory(mem))}
	log.Info("request body limits", "per_client", bodyLimits.MaxPerClient, "per_network", bodyLimits.MaxPerNetwork, "in_flight", bodyLimits.MaxInFlight, "large_in_flight", bodyLimits.MaxLargeInFlight,
		"in_flight_mib", bodyLimits.MaxInFlightBytes>>20, "waiting_mib", bodyLimits.MaxWaitingBytes>>20, "raw_kib", cfg.WAF.RawBodyLimitBytes>>10)
	requestLimits := bodylimit.RequestLimits{MaxPerClient: cfg.WAF.Requests.MaxWaitingPerClient, MaxPerNetwork: cfg.WAF.Requests.MaxWaitingPerNetwork,
		Max: bodylimit.RequestLimit(cfg.WAF.Requests.MaxWaiting, bodyMemory(mem))}
	log.Info("waiting request limits", "per_client", requestLimits.MaxPerClient, "per_network", requestLimits.MaxPerNetwork, "gateway", requestLimits.Max)
	return bodyLimits, requestLimits
}
