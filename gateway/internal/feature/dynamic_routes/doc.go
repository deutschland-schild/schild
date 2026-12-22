// Package dynamic_routes serves websites that are added while the gateway runs, in addition
// to those of the Caddyfile:
//
//   - a route has an id, hosts and upstreams (e.g. shop.example to http://127.0.0.1:8080)
//   - set, read and removed over the dashboard API, /api/v0/routes
//   - in force without a restart, and still there after one
//
// In a group a route holds for every gateway.
package dynamic_routes
