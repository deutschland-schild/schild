package gateway_test

import (
	"go/ast"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A module of a third party has to be possible: somebody outside this repository writes a feature
// against the contracts and builds it into a Caddy. So a feature of ours may use only what such a
// module could use too. The lists below say what is
// public, what is open and what stands in the way.

// publicCorePackages are what a module needs of the core.
var publicCorePackages = []string{
	"core/command_line",
	"core/modules",
	"core/state_pool",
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
	"feature/accesslock/internal/served_routes -> internal/core/caddy_config/site_routes":           "open: site_routes becomes public with caddy_config, or the two features get the routes another way",
	"feature/hot_path/internal/no_backend_without_schild -> internal/core/caddy_config/site_routes": "open: site_routes becomes public with caddy_config, or the two features get the routes another way",
	"feature/cluster/caddymodule -> internal/core/gateway_of_config":                                "gateway_of_config stays internal (decided 2026-12-26). Open: how a Caddy module outside of schild.* finds its gateway",
	"feature/hot_path/caddymodule -> internal/core/gateway_of_config":                               "gateway_of_config stays internal (decided 2026-12-26). Open: how a Caddy module outside of schild.* finds its gateway",
	"feature/servercheck/host_cli -> internal/core/gateway_settings":                                "gateway_settings stays internal (decided 2026-12-26). Open: how a command next to the gateway learns the data directory",
	"feature/setup_wizard/internal -> internal/core/gateway_settings":                               "gateway_settings stays internal (decided 2026-12-26). Open: how a command next to the gateway learns the data directory",
	"feature/behaviour/impl -> internal/host/nftfw":                                                 "open: the firewall runner is no contract",
	"feature/storage/store -> feature/audit_log/impl/audit_log_tables":                              "when the tables lie with their owners and register with the storage (RFC-0174)",
	"feature/storage/store -> feature/behaviour/impl/behaviour_tables":                              "when the tables lie with their owners and register with the storage (RFC-0174)",
	"feature/storage/store -> feature/dashboard/impl/dashboard_tables":                              "when the tables lie with their owners and register with the storage (RFC-0174)",
	"feature/storage/store -> feature/events/impl/events_tables":                                    "when the tables lie with their owners and register with the storage (RFC-0174)",
	"feature/storage/store -> feature/waf/impl/waf_tables":                                          "when the tables lie with their owners and register with the storage (RFC-0174)",
	"feature/waf/impl/registry -> feature/waf_crowdsec":                                             "when the crowdsec rules are a module",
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

// publicConfigPackages hold the settings of a module, for who writes them into a config.
var publicConfigPackages = []string{
	"feature/agentapi/config",
	"feature/allowlist/config",
	"feature/audit_log/config",
	"feature/behaviour/config",
	"feature/bots/config",
	"feature/cluster/config",
	"feature/dashboard/config",
	"feature/export/config",
	"feature/geo/config",
	"feature/hot_path/config",
	"feature/integrationapi/config",
	"feature/metrics/config",
	"feature/monitoring/config",
	"feature/servercheck/config",
	"feature/storage/config",
	"feature/waf/config",
}

// publicStoragePackages are what a feature needs to keep rows of its own in schild.db.
var publicStoragePackages = []string{
	"feature/storage/retention",
	"feature/storage/store",
	"feature/storage/table_definitions",
}

// testPackages are what the features offer the tests of others (TestTestPackagesAreForTests).
var testPackages = []string{
	"feature/accesslock/accesslocktest",
	"feature/agentapi/agentapitest",
	"feature/allowlist/allowlisttest",
	"feature/audit_log/audittest",
	"feature/behaviour/behaviourtest",
	"feature/blocked_addresses/blocked_addressestest",
	"feature/bots/botstest",
	"feature/cluster/clustertest",
	"feature/crawlers/crawlerstest",
	"feature/dashboard/dashboardtest",
	"feature/dynamic_routes/dynamic_routestest",
	"feature/events/eventstest",
	"feature/geo/geotest",
	"feature/hot_path/hot_pathtest",
	"feature/humancheck/humanchecktest",
	"feature/integrationapi/integrationapitest",
	"feature/jobs/jobstest",
	"feature/metrics/metricstest",
	"feature/monitoring/monitoringtest",
	"feature/released_clients/released_clientstest",
	"feature/servercheck/serverchecktest",
	"feature/storage/storagetest",
	"feature/waf/waftest",
	"feature/waf/waftest/enginetest",
}

// publicPackagesStillOpen are packages anybody can import today, and nobody has decided whether
// that stays. OPEN: each line says what the package is. It leaves this list when it is public for
// good, or when it is moved to where Go refuses the import.
var publicPackagesStillOpen = map[string]string{
	"feature/audit_log/outbox":               "commands on the host write their audit entries with it",
	"feature/dashboard/webui":                "the built pages of the dashboard. Nothing but dashboard needs them",
	"feature/events/stored_events":           "what an EventLog takes and the APIs answer with",
	"feature/hot_path/hard_limits":           "the fixed limits of a request, which waf reads too",
	"feature/integrationapi/portal_api_keys": "the format of the keys",
	"feature/monitoring/reqring":             "one request as the ring stores it, which other features read",
	"feature/servercheck/host_agent":         "schild-agent links it, and no gateway",
	"feature/servercheck/host_check":         "schild-agent links it too",
	"feature/servercheck/host_cli":           "the commands of the server check, which schild-agent links too",
	"feature/servercheck/host_setup":         "the systemd units of the server check, which schild-agent links too",
	"feature/storage/diskbudget":             "what the parts of the storage may take of the disk. The other packages below storage may be public, this one nobody has decided on",
	"feature/waf/ruleset":                    "the rule repositories with their states and updates, which the APIs show",
	"feature/waf_crowdsec":                   "it is no module yet, and comes with the crowdsec rules as one",
}

// unstableAPI is the sentence every public contract has in its package comment.
const unstableAPI = "The API of this package is unstable: it can change in any release (RFC-0153)."

// publicContracts are the packages that a module of a third party is written against.
func publicContracts() []string {
	return slices.Concat(publicCorePackages, modulePackages, publicConfigPackages, publicStoragePackages)
}

// TestPublicPackagesAreAFixedList: what lies below core or feature and in no folder internal can be
// imported by anybody. So that nothing gets there by accident, each such package is on one of the
// lists: a contract, the caddymodule of a module, a test package, or still open. A program (package
// main) cannot be imported.
func TestPublicPackagesAreAFixedList(t *testing.T) {
	listed := map[string]bool{} // and whether there is such a package
	for _, pkg := range slices.Concat(publicContracts(), testPackages, slices.Collect(maps.Keys(publicPackagesStillOpen))) {
		if _, twice := listed[pkg]; twice {
			t.Errorf("%s is on two lists of the public packages", pkg)
		}
		listed[pkg] = false
	}
	for _, module := range modulePackages {
		listed[module+"/caddymodule"] = false
	}
	for _, root := range []string{"core", "feature"} {
		walkNonTestGoFiles(t, root, func(path, pkgRel string, file *ast.File) {
			if file.Name.Name == "main" || isNotPublic(pkgRel) {
				return
			}
			if _, ok := listed[pkgRel]; !ok {
				t.Errorf("%s: anybody can import %s, and it is on no list of the public packages: put it into internal, or ask the maintainer", path, pkgRel)
			}
			listed[pkgRel] = true
		})
	}
	for pkg, exists := range listed {
		if !exists {
			t.Errorf("%s is on a list of the public packages, and there is no such package", pkg)
		}
	}
}

// isNotPublic reports whether Go refuses an import of pkg from outside, or will when the feature
// has left stillNamedImpl.
func isNotPublic(pkg string) bool {
	if slices.Contains(strings.Split(pkg, "/"), "internal") {
		return true
	}
	feature := featureOf(pkg)
	return stillNamedImpl[feature] != "" && strings.HasPrefix(pkg+"/", "feature/"+feature+"/impl/")
}

// TestPublicContractsSayHowStableTheyAre: whoever writes a module against a contract reads in its
// package comment that it can change.
func TestPublicContractsSayHowStableTheyAre(t *testing.T) {
	source := parseGateway(t)
	for _, pkg := range publicContracts() {
		if !slices.ContainsFunc(source.code(pkg, false), func(file *sourceFile) bool {
			return file.syntax.Doc != nil && strings.Contains(strings.Join(strings.Fields(file.syntax.Doc.Text()), " "), unstableAPI)
		}) {
			t.Errorf("the package comment of %s has to say: %s", pkg, unstableAPI)
		}
	}
}

// TestFeaturesUseOnlyWhatAThirdPartyCould: a feature imports, of this module, its own packages,
// the contracts of the other features and the public part of the core.
func TestFeaturesUseOnlyWhatAThirdPartyCould(t *testing.T) {
	used := map[string]bool{}
	walkNonTestGoFiles(t, "feature", func(path, pkgRel string, file *ast.File) {
		own := "feature/" + featureOf(pkgRel)
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			target, ours := strings.CutPrefix(target, modulePrefix)
			switch {
			case !ours:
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
