// Package ingressfile says which Caddyfile of an ingress gateway is in
// force: the one `schild ingress load` sent, kept in the data directory,
// or the file of schild.yaml (FEAT-01). It is a package of its own so that the
// gateway, the server check and the commands agree without importing each
// other.
package ingressfile

import (
	"os"
	"path/filepath"
)

// SentPath is where the gateway keeps the Caddyfile that `schild ingress
// load` sent.
func SentPath(dataDir string) string {
	return filepath.Join(dataDir, "ingress", "sent.caddyfile")
}

// InForce returns the path of the Caddyfile a start reads: SentPath when
// that file is there, else file. Without a data directory it is file.
func InForce(dataDir, file string) string {
	if dataDir == "" || file == "" {
		return file
	}
	if _, err := os.Stat(SentPath(dataDir)); err == nil {
		return SentPath(dataDir)
	}
	return file
}
