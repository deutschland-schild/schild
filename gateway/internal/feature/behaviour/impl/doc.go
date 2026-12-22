// Package impl stands around the engine, which judges every request:
//
//		request --> requests.Checker --> behaviour_engine --> events, incidents
//		                  ^                |          ^
//		                  |                v          |
//		             websiteBlocks     keptBlocks   groupBlocks <--> group
//		                  |                |
//		                  +-- schild.db ---+
//
//	  - requests.Checker: takes from a request what the engine judges it by, and writes the
//	    page for a client that is stopped
//	  - behaviour_engine: counts, and decides about blocks and limits. It keeps all of it in
//	    memory and waits for nobody
//	  - websiteBlocks: the blocks for one website, stored before they are in force
//	  - keptBlocks: writes blocks over 24 h, so that a restart does not end them. When its
//	    queue is full, a write is skipped and logged, and the block still runs
//	  - groupBlocks: hands the blocks decided here to the group and starts and ends those of
//	    the others. The package group_blocks has the rules. When the group cannot be read,
//	    the next round tries again
package impl
