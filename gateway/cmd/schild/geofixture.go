package main

import (
	"errors"
	"flag"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

func cmdGeoFixture(args []string) error {
	fs := flag.NewFlagSet("geo-fixture", flag.ExitOnError)
	out := fs.String("out", "", "file to write")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("geo-fixture: --out FILE")
	}
	return geo.WriteFixture(*out)
}
