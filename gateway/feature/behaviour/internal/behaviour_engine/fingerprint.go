package behaviour_engine

import "fmt"

// Fingerprints (FEAT-06). A fingerprint is a property of the client stack
// that stays when IP and user agent rotate. Only JA4 (BSD-3-Clause, FoxIO),
// never JA4+ (FoxIO licence). Outside schild a fingerprint is only a local
// id: a keyed hash with the per-process key, never stored beyond a window.

// FingerprintID turns raw fingerprint material into the local id (12 hex,
// keyed per process; the raw value is not kept).
func FingerprintID(kind, raw string) string {
	return fmt.Sprintf("%012x", hashString(kind+"\x00"+raw)>>16)
}
