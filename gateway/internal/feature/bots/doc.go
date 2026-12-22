// Package bots is the gateway side of the bot catalogue (contracts v0.5,
// FEAT-07, FEAT-11, contract/bots): the catalogue shipped in the binary, a
// request-path matcher and address verification with exactly the contract
// semantics, the optional FCrDNS cache and range fetch, and the robots.txt
// observation.
//
// It is the module schild.bots (caddymodule). Service is the module in one
// config, BotsState what outlives a reload: fetched ranges, names of addresses and
// the copies of robots.txt. Others ask it through modules.Bots.
// The package does not import that contract: core/modules imports the monitoring,
// whose tests need this one (TEMPORARY, until the monitoring is a module).
//
// The request path never touches the network. In the background, with their
// switches on: bots.verify.fcrdns, bots.ranges_fetch, and in proxy mode with
// the monitoring on the robots.txt of the websites, from their own upstream.
package bots
