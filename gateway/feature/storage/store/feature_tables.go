package store

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

// HasTable reports whether schild.db has a table. A build has the tables of the features it
// imports, and the file keeps those of a feature that an earlier build had. So a query for the
// table of another feature asks first. It knows the tables the file had after it was opened.
func (s *Store) HasTable(name string) bool { return s.tables[name] }

// tablesOfFeatures are the tables of the features of this build, and what the file says about
// those of the features that it lacks: their rows still end, and a client is still forgotten.
func (s *Store) tablesOfFeatures() []table_definitions.TablesOfFeature {
	return append(featuresOfBuild(), s.absent...)
}

// sharedTableOf is a table that a group shares, one of the storage or of a feature of this
// build.
func sharedTableOf(name string) (sharedTable, bool) {
	if t, ok := sharedTablesOfStorage[name]; ok {
		return t, true
	}
	for _, tables := range featuresOfBuild() {
		for _, t := range tables.Shared {
			if t.Name == name {
				return sharedTable{t.Name, t.Columns, strings.Join(t.Columns[:t.KeyColumns], ", ")}, true
			}
		}
	}
	return sharedTable{}, false
}

// deleteEnded deletes the rows of the features whose time is over, and counts them by table.
func (s *Store) deleteEnded(ctx context.Context, now time.Time) (map[string]int, error) {
	deleted := map[string]int{}
	for _, tables := range s.tablesOfFeatures() {
		for _, rows := range tables.Ending {
			if !s.HasTable(rows.Table) {
				continue
			}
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
	for _, tables := range s.tablesOfFeatures() {
		for _, rows := range tables.OfClient {
			if !s.HasTable(rows.Table) {
				continue
			}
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
