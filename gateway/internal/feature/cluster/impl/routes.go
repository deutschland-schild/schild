package impl

import (
	"errors"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// takeGroupRoute tells the module with the routes that another gateway wrote
// one. A build without it keeps the record in cluster.db and hands it on.
func (s *ClusterState) takeGroupRoute(rec *contract.Record) {
	m, ok, err := modules.Find[group.TakesGroupRoutes](s.core.Services())
	if err != nil {
		ratelog.Error(s.core.Log, "routes of the group", "err", err)
	}
	if ok {
		m.TakeGroupRoute(rec)
	}
}

// Routes are the records of the class routes.
func (s *ClusterState) Routes() group.GroupRoutes {
	if !s.running.Load() {
		return nil
	}
	return groupRoutes{s.node}
}

// groupRoutes is the node for the module with the routes: only their records. The
// methods it does not name are those of the node as they are.
type groupRoutes struct{ *mesh.Node }

func (g groupRoutes) State() ([]*contract.Record, error) { return g.Node.State(contract.ClassRoutes) }

func (g groupRoutes) Get(id string) (*contract.Record, error) {
	return g.Node.Get(contract.ClassRoutes, id)
}

func (g groupRoutes) Gen() uint64 { return g.StoreGen() }

func (g groupRoutes) Publish(r routes.Route) (*contract.Record, error) {
	return g.Node.Publish(contract.ClassRoutes, r.ID, r, false, time.Time{})
}

func (g groupRoutes) PublishRemoval(id string) (*contract.Record, error) {
	return g.Node.PublishRemoval(contract.ClassRoutes, id, contract.RouteTombstoneKeep)
}

func (g groupRoutes) PublishNew(r routes.Route) (*contract.Record, error) {
	rec, err := g.Node.PublishNew(contract.ClassRoutes, r.ID, r)
	return rec, held(err)
}

func (g groupRoutes) CancelNew(id, note string) error {
	return held(g.Node.CancelNew(contract.ClassRoutes, id, []byte(note)))
}

func (g groupRoutes) CancelledNew() (map[string]string, error) {
	notes, err := g.Node.CancelledNew(contract.ClassRoutes)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(notes))
	for id, note := range notes {
		out[id] = string(note)
	}
	return out, nil
}

func (g groupRoutes) ForgetCancelled(id string) error {
	return g.Node.ForgetCancelled(contract.ClassRoutes, id)
}

func (g groupRoutes) Keep(id string, route []byte) error {
	return g.Node.Keep(contract.ClassRoutes+"/"+id, route)
}

// held is err as the contract names it.
func held(err error) error {
	if errors.Is(err, mesh.ErrHeld) {
		return group.ErrHeld
	}
	return err
}

var _ group.GroupRoutes = groupRoutes{}
