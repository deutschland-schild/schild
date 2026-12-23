package monitoring

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// Monitoring is the module that counts the requests, samples the server and
// keeps the single requests. Both answers are the same through every reload.
type Monitoring interface {
	// Numbers is nil while monitoring.enabled is false, and when the numbers
	// cannot be stored: the gateway serves all the same.
	Numbers() Numbers
	// Requests is nil without Numbers and while monitoring.requests is off.
	Requests() Requests
	// Settings is there while the monitoring is off, too.
	Settings() Settings
	HasStorageBounds
}

// Settings is what others show of the settings of the monitoring, or go by.
type Settings struct {
	Enabled bool // monitoring.enabled
	Host    bool // the files of the server are read
	Keep    Keep
	// RequestsKeepHours is monitoring.requests.keep_hours. retention.raw_ip_days can be
	// less.
	RequestsKeepHours int
}

// Keep is how long the numbers are kept, for each resolution. It is part of the agent API.
type Keep struct {
	TenSecondsHours int `json:"ten_seconds_hours"`
	MinuteHours     int `json:"minute_hours"`
	TenMinuteDays   int `json:"ten_minute_days"`
}

// NoMonitoring counts and stores nothing, like a monitoring that is switched off. It
// stands for the module in a build without it.
var NoMonitoring Monitoring = noMonitoring{}

type noMonitoring struct{}

func (noMonitoring) Numbers() Numbers { return nil }

func (noMonitoring) Requests() Requests { return nil }

// Settings are those of a monitoring that is switched off and otherwise not set.
func (noMonitoring) Settings() Settings {
	return Settings{Keep: Keep{TenSecondsHours: 6, MinuteHours: 48, TenMinuteDays: 14}, RequestsKeepHours: 720}
}

func (noMonitoring) StorageBounds() StorageBounds { return StorageBounds{} }

// Numbers are the counted requests and the samples of the server.
type Numbers interface {
	Monitor
	CountsRequests
	SharesMetrics
	// SetStorageBudget hands over the last check of the disk budget (ADR-0011),
	// which the monitoring shows as a hint.
	SetStorageBudget(b StorageBudget)
}

// Requests are the single requests of the last hours or days.
type Requests interface {
	reqring.Requests
	SharesRequests
}

// CountsRequests is the module that counts the requests (FEAT-11). In a reload
// the instance of the config before counts its last ones: none is lost and none
// counts twice.
type CountsRequests interface {
	// Record is told of every finished request, once. It never waits for a disk
	// and keeps nothing of q.
	Record(q Request)
}
