//go:build !release

// Package dashboardtest is what the tests of others need of the dashboard (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package dashboardtest

import (
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/impl"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// DashboardService is the service of the module.
type DashboardService = impl.DashboardService

// DashboardOverview is the start page as the dashboard API answers.
type DashboardOverview = impl.Overview

// DashboardSession is what the dashboard API answers to a login.
type DashboardSession = impl.Session

// NewStoredAccounts reads and writes the accounts in schild.db.
func NewStoredAccounts(database *store.Store) *stored_accounts.StoredAccounts {
	return stored_accounts.NewStoredAccounts(database)
}
