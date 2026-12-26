package gateway_test

import (
	"go/ast"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A module of a third party has to be possible: somebody outside this repository writes a feature
// against the contracts and builds it into a Caddy. So a feature of ours may use only what such a
// module could use too. Today everything lies in internal/, and the lists below say what is to
// become public and what stands in the way.

// publicCorePackages are what a module needs of the core. They are to leave internal/.
var publicCorePackages = []string{
	"internal/core/command_line",
	"internal/core/modules",
	"internal/core/state_pool",
}

// corePackagesStillOpen are packages of the core that features import and that are not decided.
// OPEN: each line says what the question is. A package leaves this list when it is public, when
// a part of it is, or when no feature imports it any more.
var corePackagesStillOpen = map[string]string{
	"internal/core/caddy_config":  "the whole way of a config is no contract. Features use LoadSettings and ModuleSettings in commands that run next to the gateway; LoadSettings returns gateway_settings, which stays internal",
	"internal/core/caddymodule":   "it embeds Caddy. Only commands of the schild binary ask it for the modules of a build",
	"internal/core/host_commands": "the way of a command into the running gateway. It names the operations of four features and the payload of accesslock, which a third party could not add to",
}

// importsNoThirdPartyCouldMake are the imports of a feature that a module of a third party could
// not make, as "importer -> imported". TEMPORARY: each line says how it goes, and none is added.
var importsNoThirdPartyCouldMake = map[string]string{
	"internal/feature/accesslock/impl/served_routes -> internal/core/caddy_config/site_routes":           "open: site_routes becomes public with caddy_config, or the two features get the routes another way",
	"internal/feature/hot_path/impl/no_backend_without_schild -> internal/core/caddy_config/site_routes": "open: site_routes becomes public with caddy_config, or the two features get the routes another way",
	"internal/feature/cluster/caddymodule -> internal/core/gateway_of_config":                            "gateway_of_config stays internal (decided 2026-12-26). Open: how a Caddy module outside of schild.* finds its gateway",
	"internal/feature/hot_path/caddymodule -> internal/core/gateway_of_config":                           "gateway_of_config stays internal (decided 2026-12-26). Open: how a Caddy module outside of schild.* finds its gateway",
	"internal/feature/servercheck/host_cli -> internal/core/gateway_settings":                            "gateway_settings stays internal (decided 2026-12-26). Open: how a command next to the gateway learns the data directory",
	"internal/feature/setup_wizard/impl -> internal/core/gateway_settings":                               "gateway_settings stays internal (decided 2026-12-26). Open: how a command next to the gateway learns the data directory",
	"internal/feature/behaviour/impl -> internal/host/nftfw":                                             "open: the firewall runner is no contract",
	"internal/feature/storage/store -> internal/feature/audit_log/impl/audit_log_tables":                 "when the tables lie with their owners and register with the storage (RFC-0174)",
	"internal/feature/storage/store -> internal/feature/behaviour/impl/behaviour_tables":                 "when the tables lie with their owners and register with the storage (RFC-0174)",
	"internal/feature/storage/store -> internal/feature/dashboard/impl/dashboard_tables":                 "when the tables lie with their owners and register with the storage (RFC-0174)",
	"internal/feature/storage/store -> internal/feature/events/impl/events_tables":                       "when the tables lie with their owners and register with the storage (RFC-0174)",
	"internal/feature/storage/store -> internal/feature/waf/impl/waf_tables":                             "when the tables lie with their owners and register with the storage (RFC-0174)",
	"internal/feature/waf/impl/registry -> internal/feature/waf_crowdsec":                                "when the crowdsec rules are a module",
	"internal/feature/waf_crowdsec -> internal/feature/waf/impl/engine":                                  "when the crowdsec rules are a module",
}

// librariesOfFeatures are the packages of internal/lib that features import. OPEN: the library
// is not opened as a whole. A package leaves this list when it is public, because it belongs to
// how a module of Schild behaves, or when no feature needs it any more.
var librariesOfFeatures = []string{
	"internal/lib/background_loops",
	"internal/lib/blockpage",
	"internal/lib/body_temp",
	"internal/lib/buildinfo",
	"internal/lib/clientip",
	"internal/lib/config_defaults",
	"internal/lib/decide",
	"internal/lib/listenaddr",
	"internal/lib/own_listener",
	"internal/lib/pagekit",
	"internal/lib/passhash",
	"internal/lib/pathtpl",
	"internal/lib/php_form",
	"internal/lib/problem",
	"internal/lib/ratelog",
	"internal/lib/redact",
	"internal/lib/tlslisten",
	"internal/lib/uaclass",
	"internal/lib/useragent",
}

// TestFeaturesUseOnlyWhatAThirdPartyCould: a feature imports, of this module, its own packages,
// the contracts of the other features and the public part of the core.
func TestFeaturesUseOnlyWhatAThirdPartyCould(t *testing.T) {
	used := map[string]bool{}
	walkNonTestGoFiles(t, "internal/feature", func(path, pkgRel string, file *ast.File) {
		own := "internal/feature/" + featureOf(pkgRel)
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			target, ours := strings.CutPrefix(target, modulePrefix)
			switch {
			case !ours, !strings.HasPrefix(target, "internal/"):
			case target == own, strings.HasPrefix(target, own+"/"):
			case slices.Contains(contractPackages, target), slices.Contains(publicCorePackages, target):
			case slices.Contains(librariesOfFeatures, target), corePackagesStillOpen[target] != "":
				used[target] = true
			default:
				pair := pkgRel + " -> " + target
				if _, ok := importsNoThirdPartyCouldMake[pair]; !ok {
					t.Errorf("%s: %s is internal, a module of a third party could not import it", path, target)
				}
				used[pair] = true
			}
		}
	})
	for pair, how := range importsNoThirdPartyCouldMake {
		if !used[pair] {
			t.Errorf("%s is gone (it was to go: %s): take it out of importsNoThirdPartyCouldMake", pair, how)
		}
	}
	for pkg := range corePackagesStillOpen {
		if !used[pkg] {
			t.Errorf("no feature imports %s any more: take it out of corePackagesStillOpen", pkg)
		}
	}
	for _, library := range librariesOfFeatures {
		if !used[library] {
			t.Errorf("no feature imports %s any more: take it out of librariesOfFeatures", library)
		}
	}
}
