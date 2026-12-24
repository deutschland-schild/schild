//go:build !linux

package reload_socket

import (
	"errors"
	"net"
)

func firstTakesAll(*net.TCPListener) error { return errors.ErrUnsupported }
