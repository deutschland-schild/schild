// Package standard is Schild with all its modules, as the schild binary has
// them:
//
//	xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard
//
// Package caddyplugin alone is the core without the modules listed here. It loads no
// config: schild.limits is required, because nothing else checks the requests, and
// schild.storage, which keeps schild.db.
package standard

import (
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"                                // the core
	_ "github.com/deutschland-schild/schild/gateway/feature/accesslock/caddymodule"             // schild.accesslock
	_ "github.com/deutschland-schild/schild/gateway/feature/agent_api/caddymodule"              // schild.agent_api
	_ "github.com/deutschland-schild/schild/gateway/feature/allowlist/caddymodule"              // schild.allowlist
	_ "github.com/deutschland-schild/schild/gateway/feature/audit_log/caddymodule"              // schild.audit_log
	_ "github.com/deutschland-schild/schild/gateway/feature/behaviour/caddymodule"              // schild.behaviour
	_ "github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/caddymodule"      // schild.blocked_addresses
	_ "github.com/deutschland-schild/schild/gateway/feature/bots/caddymodule"                   // schild.bots
	_ "github.com/deutschland-schild/schild/gateway/feature/certificates/caddymodule"           // schild.certificates
	_ "github.com/deutschland-schild/schild/gateway/feature/cluster/caddymodule"                // schild.cluster
	_ "github.com/deutschland-schild/schild/gateway/feature/crawlers/caddymodule"               // schild.crawlers
	_ "github.com/deutschland-schild/schild/gateway/feature/dashboard/caddymodule"              // schild.dashboard
	_ "github.com/deutschland-schild/schild/gateway/feature/dynamic_routes/caddymodule"         // schild.dynamic_routes
	_ "github.com/deutschland-schild/schild/gateway/feature/events/caddymodule"                 // schild.events
	_ "github.com/deutschland-schild/schild/gateway/feature/export/caddymodule"                 // schild.export
	_ "github.com/deutschland-schild/schild/gateway/feature/geo/caddymodule"                    // schild.geo
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule"               // schild.limits
	_ "github.com/deutschland-schild/schild/gateway/feature/humancheck/caddymodule"             // schild.humancheck
	_ "github.com/deutschland-schild/schild/gateway/feature/integration_api/caddymodule"        // schild.integration_api
	_ "github.com/deutschland-schild/schild/gateway/feature/jobs/caddymodule"                   // schild.jobs
	_ "github.com/deutschland-schild/schild/gateway/feature/metrics/caddymodule"                // schild.metrics
	_ "github.com/deutschland-schild/schild/gateway/feature/monitoring/caddymodule"             // schild.monitoring
	_ "github.com/deutschland-schild/schild/gateway/feature/released_clients/caddymodule"       // schild.released_clients
	_ "github.com/deutschland-schild/schild/gateway/feature/server_check/caddymodule"           // schild.server_check
	_ "github.com/deutschland-schild/schild/gateway/feature/settings_introspection/caddymodule" // schild.settings_introspection
	_ "github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"                // schild.storage
	_ "github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"                    // schild.waf
)
