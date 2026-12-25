//go:build !release

package apptest

// CurrentSetupCode is the setup code of the first start, "" once it ended and in a build
// without the dashboard.
func (h *Harness) CurrentSetupCode() string {
	for _, m := range h.Gateway.RunningModules() {
		if m, ok := m.(interface{ FirstRunCode() string }); ok {
			return m.FirstRunCode()
		}
	}
	return ""
}
