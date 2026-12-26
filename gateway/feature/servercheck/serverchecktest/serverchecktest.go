//go:build !release

// Package serverchecktest is what the tests of others need of the server check
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package serverchecktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/servercheck/impl"
)

// ServerCheckService is the service of the module.
type ServerCheckService = impl.ServerCheckService

// CheckedHostPage is the list of the servers as the dashboard API answers.
type CheckedHostPage = impl.HostPage

// CheckedHostDetail is one server with its report as the dashboard API answers.
type CheckedHostDetail = impl.HostDetail

// LocalCheckRun is the answer of the dashboard API to a check of this server.
type LocalCheckRun = impl.LocalCheckRun

// CheckAgentPage is the list of the agents as the dashboard API answers.
type CheckAgentPage = impl.AgentPage

// CheckAgent is one agent as the dashboard API answers.
type CheckAgent = impl.Agent

// CheckAgentEnrolment is the code a new agent enrols with.
type CheckAgentEnrolment = impl.Enrolment
