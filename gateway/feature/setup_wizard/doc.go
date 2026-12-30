// Package setup_wizard writes the first Caddyfile of schild on a server.
//
// # Problem
//
// Whoever installs schild needs a config that fits the server, and there are two ways to run
// it:
//
//   - schild takes the place of a Caddy and imports its Caddyfile
//   - schild is a proxy behind another web server
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// It is the command `schild init` only. A running gateway has no part of it. The command says
// at its end what is left to do by hand.
//
// # Implementation idea
//
// It fills in a template and prints the next steps:
//
//	--caddyfile --> takeover template --+             +--> Caddyfile
//	                                    +--> check ---+
//	--upstream ---> proxy template -----+             +--> next steps, on the terminal
//
// Nothing else on the host is changed.
//
// # Implementation details
//
//   - check: the same as `schild preflight`, before anything is written.
//   - Caddyfile: an existing file is kept, unless --force is given.
//   - next steps: the lines the Caddyfile of the operator still needs, and the commands that copy its
//     certificates.
package setup_wizard
