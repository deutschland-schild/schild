package impl

import (
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// GeoFixtureCommand is `schild geo-fixture`.
var GeoFixtureCommand = command_line.Command{
	Name:  "geo-fixture",
	Short: "Writes a geo database for tests (TEST ONLY)",
	Long: `  schild geo-fixture --out FILE [--built 2026-10-01]
      TEST ONLY geo database of documentation ranges; the dashboard calls a
      database old 60 days after the day it was built`,
	Run: runGeoFixtureCommand,
}

func runGeoFixtureCommand(args []string) error {
	fs := flag.NewFlagSet("geo-fixture", flag.ExitOnError)
	out := fs.String("out", "", "file to write")
	built := fs.String("built", fixtureBuiltAt.Format(time.DateOnly), "day the database says it was built")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("geo-fixture: --out FILE")
	}
	builtAt, err := time.Parse(time.DateOnly, *built)
	if err != nil {
		return fmt.Errorf("geo-fixture: --built: %w", err)
	}
	return writeFixtureBuiltAt(*out, builtAt)
}
