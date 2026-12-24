package behaviour

import "context"

// ReleasesIncidents ends the block behind an incident for the owner of a website.
type ReleasesIncidents interface {
	// ReleaseIncident lifts the block of a client that a scenario set because of
	// a request to website. released is false for any other block.
	ReleaseIncident(ctx context.Context, website, incident string) (found, released bool, err error)
}
