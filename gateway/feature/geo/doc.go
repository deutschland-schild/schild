// Package geo tells where an address comes from:
//
//   - country and city (e.g. DE, Hamburg)
//   - network and who runs it (e.g. AS64496, Example Telekom)
//   - class of the network (e.g. residential, hosting, mobile, vpn)
//
// Supported databases:
//
//   - DB-IP Lite, which the container image ships
//   - IPinfo and MaxMind, downloaded with a token of your own
//
// Every address is looked up on this server. None is sent to a third party.
//
// Reviewed by skurfuerst on 12/2026.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
//   - Geo: the APIs ask it for an address they show, and the hot path for the client of every
//     request (CalledFromHotPath)
//   - ProvidesDatabaseSource: the dashboard shows the database in use and its last download
//
// # Implementation idea
//
// Addresses are looked up in database files:
//
//	provider --> databaseUpdater --> files --> GeoDatabase --> database_record --> country, network, class
//	(IPinfo, MaxMind)                  ^            ^
//	                          container image    address of a request
//
// # Implementation details
//
//   - databaseUpdater: only with a provider that downloads. It checks a file before it
//     replaces the old one. When that fails, the old one stays in use.
//   - files: until the first download those of the container image are used. Without any
//     file every address is unknown (ZZ).
//   - GeoDatabase: opens changed files while requests go on.
//   - database_record: what an entry means, the same for every provider. When the
//     database knows no class of the network, its name gives one.
package geo
