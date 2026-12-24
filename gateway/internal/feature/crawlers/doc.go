// Package crawlers blocks crawlers, for each website as its policy says.
//
// # Problem
//
// Many bots read websites, and not every operator wants all of them: a search engine may
// come, a collector of texts for the training of an AI may not. A policy names what is
// blocked:
//
//   - categories of bots (e.g. ai_training)
//   - single bots (e.g. gptbot), also as an exception to their category
//   - impersonators: clients that name a bot whose published addresses do not include theirs
//
// It counts what it blocked, or would have blocked in observe mode.
//
// # API
//
// The hot path asks about each request (CalledFromHotPath): for the policy of the website,
// and that policy about the bot that the request names.
//
// CrawlerPolicies shows and changes the policies. for_dashboard_api and for_agent_api ask
// it, so that the operator and a program with a token can set one.
//
// # Implementation idea
//
// A change is checked and stored, and then compiled for the gate:
//
//	dashboard, agent API, group --> CrawlersService --> schild.db
//	                                       |
//	                                       v
//	                                 CrawlersState --> CompiledPolicy --> pass, or block
//	                                       |                 ^
//	                                       v                 |
//	                                    metrics     bot and address of a request
//
// CompiledPolicy has one byte for each bot of the catalogue, so the gate waits for nobody.
//
// # Implementation details
//
//   - Whether an address belongs to the bot it names says the module schild.bots. Without
//     that module the policies stay stored and block nothing.
//   - When a change cannot be stored, nothing changes.
//   - The policies in force and the counts outlive a reload.
package crawlers
