package config_file

import (
	"errors"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
)

// HostAgentsEnv switches app servers with schild-agent back on (TEST ONLY:
// the test lab and tests). They are not part of the first gateway version
// (ADR-0012). Release builds never honour it, like the other test hooks.
const HostAgentsEnv = "SCHILD_HOST_AGENTS"

// CheckHostAgents refuses host_check.agents in the first gateway version
// (ADR-0012): no agent listener, no enrolment, no agent keys. The server check of
// the gateway itself stays.
func CheckHostAgents(cfg *config.Site, getenv func(string) string) error {
	return checkHostAgents(cfg, getenv, keys.Release)
}

func checkHostAgents(cfg *config.Site, getenv func(string) string, release bool) error {
	hc := cfg.HostCheck
	hook := getenv(HostAgentsEnv) == "1"
	if hc == nil || (hook && !release) {
		return nil
	}
	if (hc.Agents.Enabled != nil && *hc.Agents.Enabled) || len(hc.Agents.Keys) > 0 {
		msg := "host_check.agents: app servers with schild-agent are not part of this version; remove host_check.agents from schild.yaml, the server check of this host keeps working"
		if hook {
			msg += " (" + HostAgentsEnv + " is a test lab switch and is ignored in release builds)"
		}
		return errors.New(msg)
	}
	return nil
}
