// Package setup_wizard writes the first schild.yaml of a server (`schild init`):
//
//   - schild takes the place of a Caddy and loads its Caddyfile
//   - schild is a proxy behind another web server
//
// It then says what is left to do by hand. It is commands only: a running gateway has no
// part of it.
package setup_wizard
