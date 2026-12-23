package impl

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
)

// BotsService is the bot catalogue of one config, and the robots.txt of its websites:
//
//   - NewBotsService checks the shipped catalogue and starts nothing
//   - Start fetches address ranges, names of addresses and robots.txt files, as far as the
//     config allows it
//   - Stop ends the fetching. The catalogue still answers requests on their way
//
// What it learns over the network lies in BotsState, which outlives a reload.
type BotsService struct {
	*BotDetector

	// dependencies
	log *slog.Logger

	// instantiated
	robots func() *RobotsObserver // returns nil when nothing is observed

	// state
	cancel context.CancelFunc // nil before Start
}

// NewBotsService: now is the clock for the age of the ranges, nil for time.Now.
// monitoringOn is asked when all modules of the config are there, not before.
func NewBotsService(settings bots_config.BotsConfig, site *config.Site, monitoringOn func() bool, websites *sites.Registry, now func() time.Time, log *slog.Logger, state *BotsState) (*BotsService, error) {
	catalogue, err := parseShippedCatalogue()
	if err != nil {
		return nil, err
	}
	detector, err := newBotDetectorWithState(catalogue, settings, now, state)
	if err != nil {
		return nil, err
	}
	return &BotsService{BotDetector: detector, log: log,
		robots: sync.OnceValue(func() *RobotsObserver { return newRobotsObserverOf(site, monitoringOn(), websites, log, state) })}, nil
}

// newRobotsObserverOf returns nil when nothing is observed. In proxy mode the gateway
// fetches the robots.txt of each website from the upstream once an hour. In ingress mode
// there is no single upstream to ask (backends may be file servers or FastCGI); the
// websites stay "unklar" there. Only the monitoring shows what comes of it.
func newRobotsObserverOf(cfg *config.Site, monitoringOn bool, websites *sites.Registry, log *slog.Logger, state *BotsState) *RobotsObserver {
	if !monitoringOn || cfg.CaddyIngress() || cfg.Upstream.URL == "" {
		return nil
	}
	fetch, err := newUpstreamFetch(cfg.Upstream.URL, 0)
	if err != nil {
		log.Warn("robots.txt observation off", "err", err)
		return nil
	}
	return newRobotsObserverWithState(state, func() []ObservedWebsite { return observedWebsitesOf(websites.View().Websites()) }, fetch)
}

func (s *BotsService) Start() {
	if s.verifyWith.FCrDNS {
		s.log.Info("bots.verify.fcrdns on: claimed bot addresses are sent to the resolver for reverse lookups")
	}
	if !s.fetchesRanges {
		s.log.Info("bots.ranges_fetch off: range lists only come with a release; after 30 days no bot is checked against them")
	}
	var ctx context.Context
	ctx, s.cancel = context.WithCancel(context.Background())
	s.BotDetector.Start(ctx)
	if robots := s.robots(); robots != nil {
		robots.start(ctx)
	}
}

func (s *BotsService) Stop() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	s.Close()
	if robots := s.robots(); robots != nil {
		robots.close()
	}
}

// State is what the service shares with the one of the config before.
func (s *BotsService) State() *BotsState { return s.state }

// Robots is nil when no robots.txt is observed.
func (s *BotsService) Robots() *RobotsObserver { return s.robots() }

func (s *BotsService) BotID(name string) (uint16, bool) {
	id := s.ID(name)
	return id, id != 0
}

// BotName returns the name of a bot in the catalogue, "" for an unknown id.
func (s *BotsService) BotName(id uint16) string {
	if b := s.Bot(id); b != nil {
		return b.ID
	}
	return ""
}

func (s *BotsService) RobotsFetched(website string) bool {
	robots := s.robots()
	return robots != nil && !robots.fetchedAt(website).IsZero()
}

// RobotsDisallowed reports whether the robots.txt of a website asks the bot not to
// read path: false also when nobody knows.
func (s *BotsService) RobotsDisallowed(website string, bot uint16, path string) bool {
	robots := s.robots()
	if robots == nil {
		return false
	}
	b := s.Bot(bot)
	if b == nil || b.RobotsToken == "" {
		return false
	}
	no, _ := robots.disallowed(website, b.RobotsToken, path)
	return no
}

var (
	_ modules.SchildService = (*BotsService)(nil)
	_ bots.Bots             = (*BotsService)(nil)
)
