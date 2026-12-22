// Package verdict defines the hot-path inspection interfaces shared between
// the gateway request pipeline and individual protection features.
//
// Architecture: this is the bottom layer of gateway/internal. It has no
// imports of any other internal package, so both the request pipeline and
// feature/* can depend on it without import cycles.
//
// A Stage runs synchronously before the upstream backend and never performs
// blocking storage or network I/O; a Chain evaluates stages in order, stopping
// early on ActionAllow, ActionBlock or ActionChallenge. One Request is
// allocated per HTTP request and shared read-only along the chain.
package verdict
