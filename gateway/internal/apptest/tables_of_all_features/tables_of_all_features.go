// Package tables_of_all_features gives the schild.db of a test the tables of every feature, as
// in the standard build. A test package that opens a store and imports no module of its own
// imports it in a file of its external test package, <package>_test.
package tables_of_all_features

import (
	_ "github.com/deutschland-schild/schild/gateway/feature/audit_log/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/behaviour/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/dashboard/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/events/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"
)
