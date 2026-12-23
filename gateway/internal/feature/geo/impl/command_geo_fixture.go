package impl

import (
	"errors"
	"flag"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// GeoFixtureCommand is `schild geo-fixture`.
var GeoFixtureCommand = command_line.Command{
	Name:  "geo-fixture",
	Short: "Writes a geo database for tests (TEST ONLY)",
	Long: `  schild geo-fixture --out FILE
      TEST ONLY geo database of documentation ranges`,
	Run: runGeoFixtureCommand,
}

func runGeoFixtureCommand(args []string) error {
	fs := flag.NewFlagSet("geo-fixture", flag.ExitOnError)
	out := fs.String("out", "", "file to write")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("geo-fixture: --out FILE")
	}
	return WriteFixture(*out)
}
