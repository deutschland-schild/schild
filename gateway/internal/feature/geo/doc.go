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
package geo
