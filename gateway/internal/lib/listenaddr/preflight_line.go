package listenaddr

import (
	"fmt"
	"net"
)

// PreflightLine says in `schild preflight` who reaches the listener name on addr. exposed is
// the line for an address that is not loopback, "" for the usual warning.
func PreflightLine(name, addr, exposed string) string {
	_, _, err := net.SplitHostPort(addr)
	switch {
	case err != nil:
		return fmt.Sprintf("WARN      %s listen address %q is not host:port", name, addr)
	case Loopback(addr):
		return fmt.Sprintf("ok        %s on %s (loopback; reach it with ssh -L)", name, addr)
	case exposed != "":
		return exposed
	}
	return fmt.Sprintf("WARN      %s on %s is not loopback: make sure only you can reach it", name, addr)
}
