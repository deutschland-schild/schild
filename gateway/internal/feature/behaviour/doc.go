// Package behaviour stops clients that attract attention over several requests:
//
//   - scenarios (e.g. many failed logins, or a search for files such as /.env)
//   - rate limits per route (e.g. 10 logins in a minute)
//   - attacks from many addresses at once (e.g. a wave of failed logins on one route)
//
// What follows depends on the mode:
//
//   - observe: it is only counted what would have happened
//   - block: the client is blocked for a time, 15 minutes at first and longer when it
//     comes back. Over a rate limit it has to wait
//   - respond, for attacks from many addresses: the route or the account under attack is
//     slowed down, or requests of the same shape are refused. No address is blocked
//
// It also holds the blocks a person or an agent sets, for the whole gateway or for one
// website.
package behaviour
