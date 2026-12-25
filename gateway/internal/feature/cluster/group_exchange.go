package cluster

import (
	"context"
	"time"
)

// ProvidesGroupExchanges is a module that talks with itself on the other gateways: about what is
// too large for a record of the group or changes too often, or what each gateway stores in
// its own way.
type ProvidesGroupExchanges interface {
	GroupExchanges() []GroupExchange
}

// GroupExchange is what the same module on two gateways asks and tells each other. The kinds
// of the questions and messages, and what is in them, are part of contracts/cluster.md: the
// gateways of a group can run different builds for a while.
//
// The group outlives a reload and then goes on with the exchange of the new config that has
// the same name. An exchange that has to know how far it came lies in the state of its
// module. ctx ends when this gateway leaves its group.
type GroupExchange struct {
	// Name tells the exchanges of a build apart, and names the loop of Round in the log.
	Name string
	// Begin is called once, when this gateway takes part in its group and before the first
	// question arrives. nil: there is nothing to prepare.
	Begin func(ctx context.Context, others OtherGateways)
	// Answers answer the questions of other gateways, by their kind. from is the id of the
	// one that asks. After an error it gets no answer.
	Answers map[string]func(ctx context.Context, from string, question []byte) ([]byte, error)
	// Hears take the messages of other gateways, by their kind. Work that takes long goes
	// into a goroutine of its own: the other gateway waits for a second at most.
	Hears map[string]func(ctx context.Context, others OtherGateways, from string, message []byte)
	// Round is called again and again, with Every in between.
	Every time.Duration
	Round func(ctx context.Context, others OtherGateways)
}

// OtherGateways are the other members of the group, as an exchange reaches them.
type OtherGateways interface {
	// ID and Name are those of this gateway. Removed: it is no member any more, so it has
	// nobody to talk to.
	ID() string
	Name() string
	Removed() bool

	// Ask waits for the answer of one gateway. What it says is input from outside.
	Ask(ctx context.Context, id, kind string, question []byte) ([]byte, error)
	// Tell sends a message to every gateway this one reaches, and returns at once. It can
	// get lost.
	Tell(ctx context.Context, kind string, message []byte)
	// Reachable are the ids of the gateways that answered lately.
	Reachable() []string

	// PeerName is the name of a member, or its id. Members are all of them, this gateway
	// and the removed ones too.
	PeerName(id string) string
	Members() ([]ExchangeMember, error)

	// Mark is a short note in the store of this gateway, "" for none. It outlives a restart.
	Mark(key string) string
	SetMark(key, value string) error
}

// ExchangeMember is a member of the group as an exchange sees it.
type ExchangeMember struct {
	ID, Name string
	// Gateway: it runs websites and holds what the group shares.
	Gateway bool
	Self    bool // this gateway
	Removed bool // it is no member any more
}
