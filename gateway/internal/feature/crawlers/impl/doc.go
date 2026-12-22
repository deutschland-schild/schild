// Package impl checks the bot a request names against the policy of its website:
//
//	dashboard, agent API, group --> CrawlersService --> schild.db
//	                                       |
//	                                       v
//	                                 CrawlersState --> CompiledPolicy --> pass, or block
//	                                       |                 ^
//	                                       v                 |
//	                                    metrics     bot and address of a request
//
// Whether an address belongs to the bot it names says the module schild.bots. Without that
// module the policies stay stored and block nothing.
//
//   - CrawlersService: checks a change and stores it. When that fails, nothing changes
//   - CrawlersState: the policies in force, and what they did. It outlives a reload
//   - CompiledPolicy: one byte for each bot of the catalogue, so the gate waits for nobody
package impl
