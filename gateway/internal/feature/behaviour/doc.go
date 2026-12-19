// Package behaviour implements fixed scenarios over several requests
// (login brute force, credential stuffing, path probing, aggressive crawl,
// WAF repeat) and per-route token-bucket rate limits, decided locally at HTTP
// level.
//
// Architecture: feature layer (internal/feature). Everything stays on this
// server: counters, sketches and blocks live in memory, are bounded with
// eviction, and never store a request body (user names are only hashed). Blocks
// expire, and blocks over 24 h are handed to the persistence sink.
//
// It never imports internal/app or another feature. See gateway/ARCHITECTURE.md.
package behaviour
