// Package impl answers the gate at two moments of a request:
//
//	request --> Endpoint --------> other checks --> Challenge --> decide --> WAF, website
//	               |                                               |
//	               v                                               v
//	    cookie, back to the page  <-- browser solves the task <-- interstitial page
//
// HumanCheckState outlives a reload of the config, with the solutions already used.
//
//   - Endpoint: takes the solution at an address with a prefix of this gateway. A solution
//     counts once, and an address prefix has 30 attempts a minute
//   - decide: the policy of the website, the cookie, and what the gate found out before
//   - interstitial page: carries a signed task. When it cannot be made, the request goes on:
//     an error locks nobody out
//   - without JavaScript a button takes the place of the task, but not during Under Attack
//   - keys: sign tasks and cookies. They change once a day, in a group on one gateway for
//     all. The keys before stay valid next to them
package impl
