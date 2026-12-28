package internal

import (
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
)

// SettingsIntrospection has the switch. In the Caddyfile it stands where the address does:
// agent_api off.
func (s *AgentAPIService) SettingsIntrospection() settings_introspection.SettingsIntrospection {
	s.agentSwitch.mu.Lock()
	defer s.agentSwitch.mu.Unlock()
	enabled := settings_introspection.IntrospectedSetting{Path: "agent_api", Value: "off", Changed: s.agentSwitch.source(s) == author.Dashboard}
	if s.agentSwitch.on(s) {
		enabled.Value = s.apiConfig.Listen
	}
	return settings_introspection.SettingsIntrospection{Settings: []settings_introspection.IntrospectedSetting{enabled}}
}
