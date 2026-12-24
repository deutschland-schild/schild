package core

// What the gateway does for the module schild.monitoring.

// showMonitoring gives the numbers to those that are no modules yet. Called once:
// they are the same through every reload.
func (gw *Gateway) showMonitoring(set *moduleSet) {
	// A nil *T in an interface is not nil, so each is looked at.
	if n := set.monitoring.Numbers(); n != nil {
		gw.Monitor = n
	}
	if r := set.monitoring.Requests(); r != nil {
		gw.Requests = r
	}
}
