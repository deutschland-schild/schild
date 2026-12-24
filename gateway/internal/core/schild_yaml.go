package core

import "os"

// schildYAML is SchildCore.SchildYAML.
func (gw *Gateway) schildYAML() []byte { return *gw.loadedYAML.Load() }

// readSchildYAML keeps the text of the schild.yaml that was just loaded. A file that is gone
// meanwhile reads as an empty one: the settings are in force all the same.
func (gw *Gateway) readSchildYAML() {
	text, _ := os.ReadFile(gw.opts.ConfigPath)
	gw.loadedYAML.Store(&text)
}
