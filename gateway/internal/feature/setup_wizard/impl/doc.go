// Package impl writes a starter schild.yaml from a template and prints the next steps:
//
//	--caddyfile --> takeover template --+             +--> schild.yaml
//	                                    +--> check ---+
//	--upstream ---> proxy template -----+             +--> next steps, on the terminal
//
// Nothing else on the host is changed.
//
//   - check: the same as `schild preflight`, before anything is written
//   - schild.yaml: an existing file is kept, unless --force is given
//   - next steps: the lines the Caddyfile still needs, and the commands that copy its certificates
package impl
