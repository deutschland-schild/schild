// Package waf is what the gate knows of the module schild.waf (modules.WAF): an
// Instance opens a transaction for a request, ProcessHeaders and ReadBody feed
// it within the hard limits, and an Analysis says which rules matched.
//
// Coraza runs in DetectionOnly mode: the gate decides afterwards what happens
// per repository and mode. The rules are compiled and held in impl. This
// package never imports the SQLite store or the management APIs.
package waf
