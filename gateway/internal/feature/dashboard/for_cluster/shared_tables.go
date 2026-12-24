package for_cluster

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// LoginsOfGroup are the accounts of the dashboard, which every gateway of a group has.
type LoginsOfGroup interface {
	// EndSetupCode ends the setup code of this gateway once there is an account.
	EndSetupCode(ctx context.Context)
}

// SharedTables are the accounts and their sessions.
func SharedTables(logins LoginsOfGroup) []cluster.SharedTable {
	return []cluster.SharedTable{
		{Class: contract.ClassLogins, Name: "users", Taken: logins.EndSetupCode},
		{Class: contract.ClassLogins, Name: "sessions"},
	}
}
