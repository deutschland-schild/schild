// Package standard is Schild with all its modules, as the schild binary has
// them:
//
//	xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard
//
// Package caddyplugin alone is the core without the modules listed here. It loads no
// config: schild.hot_path is required, because nothing else checks the requests, and
// schild.storage, which keeps schild.db.
package standard

import (
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"                                    // the core
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/caddymodule"        // schild.accesslock
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/caddymodule"          // schild.agentapi
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/caddymodule"         // schild.allowlist
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/caddymodule"         // schild.audit_log
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/caddymodule"         // schild.behaviour
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/caddymodule" // schild.blocked_addresses
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/bots/caddymodule"              // schild.bots
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/certificates/caddymodule"      // schild.certificates
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/caddymodule"           // schild.cluster
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/caddymodule"          // schild.crawlers
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/caddymodule"         // schild.dashboard
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/caddymodule"    // schild.dynamic_routes
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/events/caddymodule"            // schild.events
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/export/caddymodule"            // schild.export
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/geo/caddymodule"               // schild.geo
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"          // schild.hot_path
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/caddymodule"        // schild.humancheck
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/caddymodule"    // schild.integrationapi
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/jobs/caddymodule"              // schild.jobs
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/metrics/caddymodule"           // schild.metrics
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/caddymodule"        // schild.monitoring
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/released_clients/caddymodule"  // schild.released_clients
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/caddymodule"       // schild.servercheck
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/storage/caddymodule"           // schild.storage
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/waf/caddymodule"               // schild.waf
)
