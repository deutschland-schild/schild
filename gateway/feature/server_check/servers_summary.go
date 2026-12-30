package server_check

import "context"

// Servers is the module that knows the servers of the operator.
type Servers interface {
	// ServersSummary is the Server card of the overview, nil for none.
	ServersSummary(ctx context.Context) *ServersSummary
}

// NoServers knows no server. It stands for the module in a build without it.
var NoServers Servers = noServers{}

type noServers struct{}

func (noServers) ServersSummary(context.Context) *ServersSummary { return nil }

// ServersSummary is Overview.servers (contracts v0.3, host-check.md).
type ServersSummary struct {
	Hosts         int64          `json:"hosts"`
	Findings      SeverityCounts `json:"findings"`
	Silent        int64          `json:"silent"`
	Unreadable    int64          `json:"unreadable"`
	PendingAgents *int64         `json:"pending_agents,omitempty"`
}

// SeverityCounts counts open findings by severity (contracts v0.3).
type SeverityCounts struct {
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
	Info     int64 `json:"info"`
}

var _ Servers = noServers{}
