package impl

import (
	"log/slog"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
)

// bodyLimits resolves the body and waiting-request limits from the settings and the memory
// limit, and logs them.
func bodyLimits(settings config.HotPathConfig, mem memlimit.Result, log *slog.Logger) (bodylimit.Limits, bodylimit.RequestLimits) {
	bodyLimits := bodylimit.Limits{MaxPerClient: settings.Body.MaxPerClient, MaxPerNetwork: settings.Body.MaxPerNetwork,
		MaxInFlight: bodylimit.InFlightLimit(settings.Body.MaxInFlight, bodyMemory(mem)), MaxInFlightBytes: settings.Body.MaxInFlightBytes,
		MaxWaitingBytesPerClient: settings.Body.MaxWaitingBytesPerClient, MaxWaitingBytesPerNetwork: settings.Body.MaxWaitingBytesPerNetwork,
		MaxWaitingBytes:  bodylimit.WaitingLimit(settings.Body.MaxWaitingBytes, bodyMemory(mem)),
		MaxLargeInFlight: bodylimit.LargeInFlightLimit(settings.Body.MaxLargeInFlight, bodyMemory(mem))}
	log.Info("request body limits", "per_client", bodyLimits.MaxPerClient, "per_network", bodyLimits.MaxPerNetwork, "in_flight", bodyLimits.MaxInFlight, "large_in_flight", bodyLimits.MaxLargeInFlight,
		"in_flight_mib", bodyLimits.MaxInFlightBytes>>20, "waiting_mib", bodyLimits.MaxWaitingBytes>>20, "raw_kib", settings.RawBodyLimitBytes>>10)
	requestLimits := bodylimit.RequestLimits{MaxPerClient: settings.Requests.MaxWaitingPerClient, MaxPerNetwork: settings.Requests.MaxWaitingPerNetwork,
		Max: bodylimit.RequestLimit(settings.Requests.MaxWaiting, bodyMemory(mem))}
	log.Info("waiting request limits", "per_client", requestLimits.MaxPerClient, "per_network", requestLimits.MaxPerNetwork, "gateway", requestLimits.Max)
	return bodyLimits, requestLimits
}
