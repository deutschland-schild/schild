// Package humancheck checks that a browser asks, and not a program: a visitor sees the
// page "Kurze Prüfung" for one or two seconds while the browser solves a small task.
//
// What a website can set:
//
//   - when the check runs (e.g. always)
//   - Under Attack: a stricter check for a time, for the whole website or its admin area
//   - paths without a check, how long a passed check counts, how hard the task is
//
// Who passed gets a cookie and is not asked again until it ends.
//
// Everything runs on this gateway: no third party, no fingerprinting, and nothing is
// stored that identifies a visitor for long.
package humancheck
