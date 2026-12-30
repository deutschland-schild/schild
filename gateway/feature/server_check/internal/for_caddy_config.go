package internal

import (
	"encoding/json"
	"slices"

	"github.com/deutschland-schild/schild/contract/storage"
)

// CheckCaddyConfig warns about each log file that Caddy does not rotate itself (ADR-0011,
// contracts/storage-bounds.md section 6). The factory calls it, because no service exists
// while a config is checked.
//
// Caddy's `output file <path> { roll_disabled }` leaves the rotation to logrotate. The
// embedded Caddy never reopens the file, so a rule that moves it (the logrotate default
// "create") makes Caddy write into the rotated file forever. The rule needs copytruncate, and
// `schild check` proposes one (logs.logrotate_config).
func CheckCaddyConfig(next, running []byte) (warnings []string) {
	if running != nil {
		return nil // the command has printed them: they are about the Caddyfile alone
	}
	for _, path := range logFilesWithoutRolling(next) {
		warnings = append(warnings, storage.WarnLogRollDisabled+": output file "+path+
			" uses roll_disabled; the embedded Caddy does not reopen it, so the logrotate rule needs copytruncate (schild check: logs.logrotate_config)")
	}
	return warnings
}

// logFilesWithoutRolling are the files of the log writers in cfgJSON that have rolling
// disabled, sorted and each once.
func logFilesWithoutRolling(cfgJSON []byte) []string {
	var config struct {
		Logging struct {
			Logs map[string]struct {
				Writer struct {
					Output   string `json:"output"`
					Filename string `json:"filename"`
					Roll     *bool  `json:"roll"`
				} `json:"writer"`
			} `json:"logs"`
		} `json:"logging"`
	}
	if json.Unmarshal(cfgJSON, &config) != nil {
		return nil
	}
	var files []string
	for _, log := range config.Logging.Logs {
		if w := log.Writer; w.Output == "file" && w.Roll != nil && !*w.Roll && w.Filename != "" {
			files = append(files, w.Filename)
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}
