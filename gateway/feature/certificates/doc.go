// Package certificates refuses or reports what stands in the way of a certificate in a
// Caddyfile.
//
// # Problem
//
// Caddy obtains and renews the certificates of the websites. Two things it takes without a
// word, and they go wrong later:
//
//   - a DNS provider without a usable API token. Caddy starts, and the first order that needs
//     the token fails, maybe weeks later when a certificate is renewed
//   - its ACME server (acme_server), which issues certificates to others. It parses keys and
//     tokens of its clients through a library with known flaws (GHSA-mgcc-cww5-fp2q), and a
//     gateway obtains certificates and issues none
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// None. The module only looks at the config of Caddy: it refuses acme_server and warns about
// the token. A build without it does neither.
//
// # Implementation idea
//
//	Caddyfile --> config of Caddy --> CheckCaddyConfig --> refusal, warnings
//
// # Implementation details
//
//   - The token is read as Caddy will read it, from a file or a variable of the environment, in
//     the process that checks. No warning holds a token.
//   - The folder of the certificates is a matter of the core, which refuses a reload to another
//     one. cluster shares what lies in it with the group.
package certificates
