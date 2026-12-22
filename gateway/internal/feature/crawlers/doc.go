// Package crawlers blocks crawlers, for each website as its policy says:
//
//   - categories of bots (e.g. ai_training)
//   - single bots (e.g. gptbot), also as an exception to their category
//   - impersonators: clients that name a bot whose published addresses do not include theirs
//
// A policy is set in the dashboard or through the agent API, and counts what it blocked, or
// would have blocked in observe mode.
package crawlers
