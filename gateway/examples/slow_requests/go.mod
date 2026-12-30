module example.com/slow_requests

go 1.27.5

require (
	github.com/caddyserver/caddy/v2 v2.11.9
	github.com/deutschland-schild/schild/gateway v0.0.0
	github.com/prometheus/client_golang v1.25.0
)

// Only because the example lies in the repository of Schild. In a repository of your own, name a
// version of the gateway above and leave these lines out.
replace (
	github.com/deutschland-schild/schild/contract => ../../../contract
	github.com/deutschland-schild/schild/gateway => ../..
)
