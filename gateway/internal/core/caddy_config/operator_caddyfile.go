package caddy_config

import (
	"errors"
	"os"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// CheckCaddyfile adapts and checks the Caddyfile at caddyfile with the site blocks the modules
// add on the data directory. The default storage root is <dataDir>/caddy. loaded are the modules of
// the config by their ID, with their settings.
func CheckCaddyfile(caddyfile, dataDir string, loaded map[string]modules.SchildServiceFactory) (*Ingress, error) {
	ing, _, err := CheckCaddyfileForCommand(caddyfile, dataDir, loaded)
	return ing, err
}

// CheckCaddyfileForCommand is CheckCaddyfile for a command that only checks (schild
// ingress validate, schild preflight). note says what it could not look at,
// for example because its user has no access to the data directory.
func CheckCaddyfileForCommand(caddyfile, dataDir string, loaded map[string]modules.SchildServiceFactory) (ing *Ingress, note string, err error) {
	added, err := SiteBlocksOrRefusal(caddyfile, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
		return nil, "", err
	}
	if err != nil {
		note = err.Error()
	}
	f := ConfigFor{Caddyfile: caddyfile, DataDir: dataDir, Loaded: loaded}
	var text []byte // nil: the file
	if len(added) > 0 {
		if text, err = os.ReadFile(caddyfile); err != nil {
			return nil, note, err
		}
		var leftOut error
		if added, leftOut = f.withoutNewAddresses(text, added); leftOut != nil {
			note = strings.TrimSuffix(strings.Join(linesOf(leftOut), "\n")+"\n"+note, "\n")
		}
	}
	n, err := f.CheckCaddyfile(text, added)
	return n.Ingress, note, err
}
