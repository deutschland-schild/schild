// Package process_log makes the logger for what runs without Caddy, which has its own. It
// imports nothing of the gateway, so that schild-agent can use it.
package process_log

import (
	"log/slog"
	"os"
	"strings"
)

// Logger is the process logger of both binaries: JSON (or text with
// SCHILD_LOG_FORMAT=text) to stdout, level from SCHILD_LOG_LEVEL.
func Logger(component string) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(os.Getenv("SCHILD_LOG_LEVEL")) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if strings.ToLower(os.Getenv("SCHILD_LOG_FORMAT")) == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	return slog.New(h).With("component", component)
}
