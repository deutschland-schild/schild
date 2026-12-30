// Package group_blocks holds the rules for the blocks of a group: which record starts a
// block here, which one a lift, a release or an erasure ends, and what this
// node tells the others (contracts/cluster.md section 5).
//
// It decides and does nothing itself: the caller hands it the records and the
// time and carries out the plan. So each rule can be tested without a group, a
// clock or a database.
package group_blocks
