// Package humancheck checks that a browser asks, and not a program.
//
// # Problem
//
// During an attack thousands of programs ask for a website, and each address alone looks
// harmless. A visitor sees the page "Kurze Prüfung" for one or two seconds, while the
// browser solves a small task. A simple program does not solve it. Who passed gets a cookie
// and is not asked again until it ends.
//
// What a website can set:
//
//   - when the check runs (e.g. always)
//   - Under Attack: a stricter check for a time, for the whole website or its admin area
//   - paths without a check, how long a passed check counts, how hard the task is
//
// Everything runs on this gateway: no third party, no fingerprinting, and nothing is
// stored that identifies a visitor for long.
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The hot path asks at two moments of a request: whether it brings the solution of a task
// (AnswerEndpoint), and later whether the visitor has to solve one (Answer): CalledFromHotPath.
//
// The dashboard API has endpoints that show and change what a website has set.
//
// # Implementation idea
//
//	request --> AnswerEndpoint --> other checks --> Answer --> decide --> WAF, website
//	               |                                             |
//	               v                                             v
//	    cookie, back to the page  <-- browser solves the task <-- interstitial page
//
// decide looks at the policy of the website, the cookie, and what the hot path found
// out before. The page carries a signed task, so nothing is stored for a visitor who only sees
// it.
//
// # Implementation details
//
//   - A solution counts once, and an address prefix has 30 attempts a minute. The solutions
//     already used outlive a reload.
//   - When the page cannot be made, the request goes on: an error locks nobody out.
//   - Without JavaScript a button takes the place of the task, but not during Under Attack.
//   - The solution goes to an address with a prefix of this gateway.
//   - The keys sign tasks and cookies. They change once a day, in a group on one gateway for
//     all. The keys before stay valid next to them.
package humancheck
