// Package blocked_addresses keeps out the addresses that the owner of a website does not want.
//
// # Problem
//
// The customer of a hoster sees in the portal who misuses the website, and wants to stop that
// client without asking the operator of the server. The block holds for this one website: the
// others on the same gateway must not notice it.
//
// What can be blocked:
//
//   - an address
//   - a network, at most /24 for IPv4 and /48 for IPv6
//
// Every block has a reason and an end, 30 days at most, and a website has at most 50.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The hot path asks about each request that does not come from an own address
// (CalledFromHotPath). A blocked client gets the block page, without a number of an incident.
//
// BlockedAddresses shows, sets and lifts blocks. A portal does it through the integration API
// (IntegrationEndpoints). In a group of gateways the blocks are shared (SharedValues).
//
// Blocks for the whole gateway, set by a person, an agent or a scenario, belong to the module
// schild.behaviour.
//
// # Implementation idea
//
//	portal, group --> BlockedAddressesService --> schild.db
//	                           |
//	                           v
//	            BlockedAddressesState <-- AnswerBlockedAddress <-- request
//
// A block is stored before it is in force.
//
// # Implementation details
//
//   - A block that is over stays in the list until the next change, and matches nobody.
//   - When the list in schild.db cannot be read, a change is refused: it would store its own
//     block over all others.
//   - The blocks in force outlive a reload, and never reach the firewall of the host.
package blocked_addresses
