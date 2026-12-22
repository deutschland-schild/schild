package main

// Compile the Hetzner DNS provider into the standalone schild binary so
// wildcard/internal ACME certificates work out of the box (ADR-0014).
// Kept in cmd/schild (not internal/core/caddymodule) so xcaddy builds that
// import gateway/caddyplugin never collide with an operator's own
// caddy-dns/hetzner (v1 or v2) plugin.
import _ "github.com/caddy-dns/hetzner/v2"
