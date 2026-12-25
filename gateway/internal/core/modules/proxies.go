package modules

// ProxiesInFront says whom schild believes the address of a visitor: the option servers of the
// Caddyfile, with trusted_proxies and client_ip_headers. Without it nobody is believed, and
// the client is who opened the connection.
type ProxiesInFront struct {
	Trusted []string // ranges of addresses
	Headers []string // that carry the address of the visitor, the first one wins
}
