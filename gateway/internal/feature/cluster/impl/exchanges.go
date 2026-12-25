package impl

import (
	"context"
	"errors"
	"fmt"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

var errNoExchange = errors.New("cluster: the config in force has no such exchange")

// exchangesOf asks the modules of a config once. Two exchanges with one name or one kind
// would take each other's messages, so such a build is refused.
func exchangesOf(having []group.ProvidesGroupExchanges) (exchanges []group.GroupExchange, err error) {
	taken := map[string]bool{}
	take := func(what string) {
		if taken[what] {
			err = errors.Join(err, fmt.Errorf("two modules have the %s of the group", what))
		}
		taken[what] = true
	}
	for _, module := range having {
		for _, exchange := range module.GroupExchanges() {
			take("exchange " + exchange.Name)
			for kind := range exchange.Answers {
				take("question " + kind)
			}
			for kind := range exchange.Hears {
				take("message " + kind)
			}
			exchanges = append(exchanges, exchange)
		}
	}
	return exchanges, err
}

// startExchanges connects the exchanges of the modules with the node. It is done once, and
// each call asks for the exchange of the config in force.
func (s *ClusterState) startExchanges(ctx context.Context) {
	others := otherGateways{s.node}
	for _, exchange := range s.connected.Load().exchanges {
		if exchange.Begin != nil {
			exchange.Begin(ctx, others)
		}
		name := exchange.Name
		for kind := range exchange.Answers {
			s.node.OnAsk(kind, func(from string, question []byte) ([]byte, error) {
				if answer := s.exchange(name).Answers[kind]; answer != nil {
					return answer(ctx, from, question)
				}
				return nil, errNoExchange
			})
		}
		for kind := range exchange.Hears {
			s.node.OnTell(kind, func(from string, message []byte) {
				if hear := s.exchange(name).Hears[kind]; hear != nil {
					hear(ctx, others, from, message)
				}
			})
		}
		if exchange.Round != nil {
			s.loop(name, tick(exchange.Every, func() { s.exchangeRound(ctx, name) }))
		}
	}
}

func (s *ClusterState) exchangeRound(ctx context.Context, name string) {
	if round := s.exchange(name).Round; round != nil {
		round(ctx, otherGateways{s.node})
	}
}

// exchange is that of the config in force, an empty one when it has none of the name.
func (s *ClusterState) exchange(name string) group.GroupExchange {
	for _, exchange := range s.connected.Load().exchanges {
		if exchange.Name == name {
			return exchange
		}
	}
	return group.GroupExchange{}
}

// otherGateways is the node for the exchanges. The methods it does not name are those of
// the node as they are.
type otherGateways struct{ *mesh.Node }

func (o otherGateways) Members() ([]group.ExchangeMember, error) {
	st, err := o.Live()
	if err != nil {
		return nil, err
	}
	members := make([]group.ExchangeMember, 0, len(st.Members))
	for _, m := range st.Members {
		members = append(members, group.ExchangeMember{ID: m.ID, Name: m.Member.Name,
			Gateway: m.Member.Role == contract.RoleGateway, Self: m.Self, Removed: m.Removed})
	}
	return members, nil
}

var _ group.OtherGateways = otherGateways{}
