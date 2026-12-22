//go:build !linux

package caddymodule

import (
	"errors"
	"net"
)

func firstTakesAll(*net.TCPListener) error { return errors.ErrUnsupported }
