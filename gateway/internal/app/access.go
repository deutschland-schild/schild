package app

import "errors"

// AccessByDashboard: the dashboard changed a setting of a website.
const AccessByDashboard = "dashboard"

// ErrAccessWebsite: the website is unknown here.
var ErrAccessWebsite = errors.New("unknown website")
