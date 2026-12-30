//go:build !release

// Package server_checktest is what the tests of others need of the server check
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package server_checktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal"
)

// ServerCheckService is the service of the module.
type ServerCheckService = internal.ServerCheckService

// CheckedHostPage is the list of the servers as the dashboard API answers.
type CheckedHostPage = internal.HostPage

// CheckedHostDetail is one server with its report as the dashboard API answers.
type CheckedHostDetail = internal.HostDetail

// LocalCheckRun is the answer of the dashboard API to a check of this server.
type LocalCheckRun = internal.LocalCheckRun

// CheckAgentPage is the list of the agents as the dashboard API answers.
type CheckAgentPage = internal.AgentPage

// CheckAgent is one agent as the dashboard API answers.
type CheckAgent = internal.Agent

// CheckAgentEnrolment is the code a new agent enrols with.
type CheckAgentEnrolment = internal.Enrolment

// AllowAgentsEnv is the variable that switches app servers with schild-agent on (ADR-0012).
const AllowAgentsEnv = "SCHILD_HOST_AGENTS"
