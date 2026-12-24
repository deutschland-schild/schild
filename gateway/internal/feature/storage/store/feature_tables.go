package store

import (
	"context"
	"net/netip"
	"strings"
	"time"

	behaviour_tables "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/for_storage"
	dashboard_tables "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/for_storage"
	events_tables "github.com/deutschland-schild/schild/gateway/internal/feature/events/for_storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/table_definitions"
	waf_tables "github.com/deutschland-schild/schild/gateway/internal/feature/waf/for_storage"
)

// tablesOfFeatures are the tables that a feature owns. Its folder for_storage describes
// them, and its queries lie with it. The list names every feature, also one that a build
// leaves out: schild.db has one version, and it is the same file in every build.
var tablesOfFeatures = []table_definitions.TablesOfFeature{
	{Baseline: events_tables.Tables},
	dashboard_tables.Tables(),
	behaviour_tables.Tables(),
	waf_tables.Tables(),
}

// baselineSchema is every table, index and trigger of the baseline of schild.db
// (migrate.go), created at once in a new file.
func baselineSchema() string {
	schema := baseSchema
	for _, tables := range tablesOfFeatures {
		schema += tables.Baseline
	}
	return schema
}

// withTablesOfFeatures adds the shared tables of the features to those of the storage.
func withTablesOfFeatures(shared map[string]sharedTable) map[string]sharedTable {
	for _, tables := range tablesOfFeatures {
		for _, t := range tables.Shared {
			shared[t.Name] = sharedTable{t.Name, t.Columns, strings.Join(t.Columns[:t.KeyColumns], ", ")}
		}
	}
	return shared
}

// deleteEnded deletes the rows of the features whose time is over, and counts them by table.
func (s *Store) deleteEnded(ctx context.Context, now time.Time) (map[string]int, error) {
	deleted := map[string]int{}
	for _, tables := range tablesOfFeatures {
		for _, rows := range tables.Ending {
			res, err := s.q(ctx).ExecContext(ctx, "DELETE FROM "+rows.Table+" WHERE "+rows.EndColumn+" < ?", Millis(now))
			if err != nil {
				return deleted, err
			}
			n, _ := res.RowsAffected()
			deleted[rows.Table] = int(n)
		}
	}
	return deleted, nil
}

// deleteRowsOfClient deletes what the features keep about the client of an address.
func (s *Store) deleteRowsOfClient(ctx context.Context, ip string) error {
	client := clientKeyOf(ip)
	if client == "" {
		return nil
	}
	for _, tables := range tablesOfFeatures {
		for _, rows := range tables.OfClient {
			if _, err := s.q(ctx).ExecContext(ctx, "DELETE FROM "+rows.Table+" WHERE "+rows.ClientColumn+" = ?", client); err != nil {
				return err
			}
		}
	}
	return nil
}

// clientKeyOf is how a row names the client of ip (table_definitions.RowsOfClient): the
// address for IPv4, the first address of the /64 for IPv6.
func clientKeyOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.Addr().String()
}
