package internal

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
)

// IntrospectedGateways is the answer of getSettingsIntrospection.
type IntrospectedGateways struct {
	Gateways []gateway         `json:"gateways"`
	Settings []comparedSetting `json:"settings"`
}

func (s *SettingsIntrospectionService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{{Method: "GET", Path: "/settings-introspection", Operation: "getSettingsIntrospection", Handler: s.getSettingsIntrospection}}
}

func (s *SettingsIntrospectionService) getSettingsIntrospection(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	gateways, err := s.allGateways(r.Context())
	if err != nil {
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, IntrospectedGateways{Gateways: gateways, Settings: compare(gateways)})
}
