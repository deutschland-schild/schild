// Package request_path is the request path of `schild run`: it drives one HTTP request
// from attribution through the timed WAF phases, the decision, the block page
// and the hand-over to the reverse proxy, and keeps the local bookkeeping
// (events, counters, incidents) off the request path.
//
// Gate.Serve runs the stages start, guardStop, allowBypass, evaluate,
// decideRequest and handover. Each stage reads compiled state from an atomic
// pointer; a failed inspection is answered 503, never passed.
package request_path
