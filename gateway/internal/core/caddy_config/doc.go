// Package caddy_config is the way of a config to Caddy. It is the same at a start, at every
// reload, and in a command that only checks.
//
// # Problem
//
// Caddy runs one config, and many have a say in it: the operator with a Caddyfile, a module
// with websites it adds while the gateway runs, a module that stores the certificates
// elsewhere, another one that lets no website reach its backend unchecked, and the core,
// which keeps the admin API closed. Whoever checks has to see what all the others did.
//
// # The way
//
//  1. Read the Caddyfile. Its global option schild has the settings.
//  2. Put the site blocks of the modules behind it (modules.ProvidesSiteBlocks): nothing but site
//     blocks, on no other port than the Caddyfile, and no host twice. A start goes on without
//     a site block on another port.
//  3. Let Caddy's own adapter make JSON of both, and set the root of the certificate storage.
//  4. Let every module change its part (modules.ChangesCaddyConfig).
//  5. Close the admin API, and give each site the name of its website.
//  6. Let every module check the result, also against the config that runs
//     (modules.ChecksCaddyConfig). So schild.hot_path sees whether a site lost the handler
//     schild.
//  7. Compare the addresses of all listeners: those of the sites, of schild and of its modules.
//  8. Add the app schild and the admin API on a socket that only the user of schild opens
//     (ADR-0018).
//
// Any step can refuse the config. At a reload the running one stays in force then.
//
// # Details
//
//   - ConfigFor.CheckCaddyfile takes steps 1 to 6. Adapt takes all of them: it is
//     the adapter of `schild run` and `schild reload`, in the process of the command.
//   - The gateway goes the same way once more with the text it finds in the config
//     (Caddyfile), and refuses a config that comes out different (ConfigFor.CheckCaddyfileOf).
//     What it compares with the config that runs lies in RunningConfig.
//   - The rules of the core are few: the admin API, the root of the certificate storage, the
//     addresses. Every other rule belongs to a module and lies in its
//     internal/for_caddy_config.go.
//   - The report of a Caddyfile (Ingress.Check) lists the sites as the operator wrote them,
//     so it is read before a module changes the config (site_routes).
//   - The commands of the host that work next to the gateway read their settings here too
//     (LoadSettings, ModuleSettings).
//   - A config whose sites the operator wrote as JSON for a Caddy of his own does not come
//     through here. schild reads the hosts of its named websites from what Caddy made of it
//     (WebsitesOfOwnSites), and no more. At a reload a module can still refuse it
//     (ConfigFor.CheckUnknownSites).
package caddy_config
