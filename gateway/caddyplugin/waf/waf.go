// Package waf is the minimal Schild WAF profile for xcaddy: Caddy with the
// Schild core app, limits (http.handlers.schild), storage and waf (OWASP CRS,
// CrowdSec Hub and local rules), without the dashboard, cluster or other
// optional modules.
//
//	xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/waf
//
// Combine with individual modules from gateway/feature/<name>/caddymodule to
// add behaviour, allowlist, bots, metrics, dashboard, etc., or use
// gateway/caddyplugin/standard for the full Schild Gateway bundle.
package waf

import (
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"                  // the core
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule" // schild.limits
	_ "github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"  // schild.storage
	_ "github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"      // schild.waf
)
