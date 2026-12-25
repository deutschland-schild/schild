// Package tlslisten puts TLS on the listener of a management API.
package tlslisten

import (
	"crypto/tls"
	"net"
)

// Wrap loads a certificate and its key once and wraps ln with TLS 1.3 (Go's
// default TLS 1.3 cipher suites and curves). It closes ln on an error. The
// dashboard and the integration API use it (ADR-0007, ADR-0009).
func Wrap(ln net.Listener, certFile, keyFile string) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}), nil
}
