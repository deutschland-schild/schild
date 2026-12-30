// Package listenaddr says who reaches a listen address.
package listenaddr

import (
	"net"
	"net/netip"
)

// Loopback reports whether a listen address only serves this host. An empty
// host, a name other than localhost and an unreadable address do not count.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// EveryInterface reports whether a listen address names every interface of the
// host: 0.0.0.0, [::] or no host at all.
func EveryInterface(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}
