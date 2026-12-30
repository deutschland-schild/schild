// Package size_settings checks and prints the sizes in the settings, which are written as in
// Caddy: 10MB or 64MiB. A setting holds them in bytes.
package size_settings

import (
	"fmt"
	"strconv"
)

// The units a limit is written in.
const (
	KiB = int64(1) << 10
	MiB = int64(1) << 20
	GiB = int64(1) << 30
	TiB = int64(1) << 40
)

// Check refuses a size outside of least and most.
func Check(bytes, least, most int64) error {
	if bytes < least || bytes > most {
		return fmt.Errorf("%s is not between %s and %s", Text(bytes), Text(least), Text(most))
	}
	return nil
}

// InMiB is a size as a whole number of MiB, rounded up. The APIs and the disk budget count so.
func InMiB(bytes int64) int { return int((bytes + MiB - 1) / MiB) }

// Text is a size as somebody writes it in a Caddyfile.
func Text(bytes int64) string {
	for _, unit := range []struct {
		bytes int64
		name  string
	}{{TiB, "TiB"}, {GiB, "GiB"}, {1e9, "GB"}, {MiB, "MiB"}, {1e6, "MB"}, {KiB, "KiB"}, {1e3, "kB"}} {
		if bytes != 0 && bytes%unit.bytes == 0 {
			return strconv.FormatInt(bytes/unit.bytes, 10) + unit.name
		}
	}
	return strconv.FormatInt(bytes, 10) + "B"
}
