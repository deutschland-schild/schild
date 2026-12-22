package bots

import (
	"context"
	"log/slog"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// Service is the bot catalogue in one config: its switches, and the robots.txt
// of the websites. All that lasts longer is in Learned.
type Service struct {
	*Engine
	robots *Robots // nil: not observed
	log    *slog.Logger
	cancel context.CancelFunc // nil before Start
}

// NewService returns the bot catalogue of the config cfg. now is the clock for
// the age of the ranges, nil: time.Now. It starts nothing.
func NewService(cfg *config.Site, websites *sites.Registry, now func() time.Time, log *slog.Logger, learned *Learned) (*Service, error) {
	c, err := shippedCatalogue()
	if err != nil {
		return nil, err
	}
	e, err := newEngine(c, cfg.Bots, now, learned)
	if err != nil {
		return nil, err
	}
	return &Service{Engine: e, robots: robotsOf(cfg, websites, log, learned), log: log}, nil
}

// robotsOf returns the robots.txt observation: in proxy mode the gateway
// fetches each website's robots.txt from the upstream once an hour. In ingress
// mode there is no single upstream to ask (backends may be file servers or
// FastCGI); the websites stay "unklar" there (nil). Only the monitoring shows
// what comes of it.
func robotsOf(cfg *config.Site, websites *sites.Registry, log *slog.Logger, learned *Learned) *Robots {
	if !cfg.Monitoring.On() || cfg.CaddyIngress() || cfg.Upstream.URL == "" {
		return nil
	}
	fetch, err := ProxyFetch(cfg.Upstream.URL, 0)
	if err != nil {
		log.Warn("robots.txt observation off", "err", err)
		return nil
	}
	return newRobots(learned, func() []RobotsSite { return RobotsSitesOf(websites.View().Websites()) }, fetch)
}

// Start begins to fetch address ranges and robots.txt files, as far as the config
// allows it.
func (s *Service) Start() {
	if s.opt.FCrDNS {
		s.log.Info("bots.verify.fcrdns on: claimed bot addresses are sent to the resolver for reverse lookups")
	}
	if !s.fetch {
		s.log.Info("bots.ranges_fetch off: range lists only come with a release; after 30 days no bot is checked against them")
	}
	var ctx context.Context
	ctx, s.cancel = context.WithCancel(context.Background())
	s.Engine.Start(ctx)
	if s.robots != nil {
		s.robots.Start(ctx)
	}
}

// Stop ends the fetching. The catalogue still answers: requests on their way ask it.
func (s *Service) Stop() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	s.Close()
	if s.robots != nil {
		s.robots.Close()
	}
}

// Learned is what the service shares with the one of the config before.
func (s *Service) Learned() *Learned { return s.learned }

// Robots is the robots.txt observation, nil when it is off.
func (s *Service) Robots() *Robots { return s.robots }

// BotID returns the id of a bot by its name in the catalogue.
func (s *Service) BotID(name string) (uint16, bool) {
	id := s.ID(name)
	return id, id != 0
}

// BotName returns the name of a bot in the catalogue, "" for an unknown id.
func (s *Service) BotName(id uint16) string {
	if b := s.Bot(id); b != nil {
		return b.ID
	}
	return ""
}

// RobotsFetched reports whether the robots.txt of a website is known.
func (s *Service) RobotsFetched(website string) bool {
	return s.robots != nil && !s.robots.FetchedAt(website).IsZero()
}

// RobotsDisallowed reports whether the robots.txt of a website asks the bot not to
// read path: false also when nobody knows.
func (s *Service) RobotsDisallowed(website string, bot uint16, path string) bool {
	if s.robots == nil {
		return false
	}
	b := s.Bot(bot)
	if b == nil || b.RobotsToken == "" {
		return false
	}
	no, _ := s.robots.Disallowed(website, b.RobotsToken, path)
	return no
}
