// Package blockrules implements the pure domain rules for cluster-wide
// incident blocks, lifts, releases and erasures (contracts/cluster.md
// section 5).
//
// Architecture: feature layer (internal/feature). It is the pure domain part
// of a feature: no database, HTTP or cluster-transport dependencies, and every
// time lookup flows through an injectable clock so each rule is verified
// deterministically in unit tests.
//
// It never imports internal/app or another feature. See gateway/ARCHITECTURE.md.
package blockrules
