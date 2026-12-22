// Package impl builds the rules of all repositories into one set, and swaps it while
// requests go on:
//
//		crs ------+
//		crowdsec -+--> registry.RuleRegistry --> registry.Composer --> engine.Engine --> matches
//		local ----+                                                         ^
//		                                                                 request
//
//	  - RuleRegistry: which repository is on, and which rules are disabled
//	  - Composer: compiles the new set next to the running one. When that fails, the
//	    running one stays. At the start, crowdsec rules that do not compile are left out;
//	    rules of rules.d that do not compile stop the start
//	  - Engine: holds the engine.Instance that runs. A request keeps the one it began with
//
// WAFState holds all of this and outlives a reload, so the rules are not compiled again.
package impl
