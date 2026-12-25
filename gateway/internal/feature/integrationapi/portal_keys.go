package integrationapi

import "errors"

var (
	ErrNoSuchKey         = errors.New("no such portal key")
	ErrWebsiteNotCovered = errors.New("the portal key does not cover the website")
	ErrInvalidDataFrom   = errors.New("not now, a time as RFC 3339, or empty")
)
