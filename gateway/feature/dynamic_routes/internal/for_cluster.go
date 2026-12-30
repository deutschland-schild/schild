package internal

import (
	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// TakeGroupRoute notes that another gateway wrote the record rec of a route. It
// does not put in rec as it came: it puts in the record that is the state
// of the route at that moment, which may be a later one of this gateway or
// of a third. Then it schedules the load.
func (m *DynamicRoutesState) TakeGroupRoute(rec *contract.Record) {
	if f := testRouteTake.Load(); f != nil {
		(*f)(m.core.DataDir, rec.ID, false)
		defer (*f)(m.core.DataDir, rec.ID, true)
	}
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if err := m.ensureRoutesLocked(); err != nil {
		ratelog.Error(m.core.Log, "routes: a record of the group is not put in: "+err.Error())
		return
	}
	cur, err := m.groupRoutes().Get(rec.ID)
	if err != nil || cur == nil {
		// The look compares the view with the records.
		m.stale = true
		if err != nil {
			ratelog.Warn(m.core.Log, "routes: the record of a route is not read, trying again", "id", rec.ID, "err", err)
		}
		return
	}
	if !m.putRouteRecordLocked(cur) {
		return
	}
	if err := m.saveRoutesLocked(); err != nil {
		ratelog.Warn(m.core.Log, "routes: schild.db is not written, trying again", "err", err)
	}
	m.scheduleLoadLocked()
}
