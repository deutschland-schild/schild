// Package reqring is what others can ask about the single requests of the last hours
// or days:
//
//   - a list of them, filtered (e.g. by path, country or rule)
//   - what a visitor did around an incident
//   - which pages and visitors the alerts of a rule are about
//   - which bots came
//   - the requests of an address, and their erasure
//
// The gateways of a group exchange requests, so the form on the wire (wire.go) belongs
// to it too.
package reqring
