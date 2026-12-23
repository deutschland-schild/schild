package impl

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// What the tests in impl_test need. They run a whole gateway, which imports this
// package, so they cannot lie in it.

// The answers of the API, for the tests that compare them with
// contracts/api/client-dashboard.openapi.yaml.
type (
	AgentAPISwitch      = agentapi.Switch
	AgentCallLog        = agentCallLog
	AuditPage           = auditPage
	BehaviourHit        = behaviourHit
	BehaviourHitDetail  = behaviourHitDetail
	BehaviourHitPage    = behaviourHitPage
	BehaviourSettings   = behaviourSettings
	BlockList           = blockList
	DetectorSetting     = detectorSetting
	DistributedSettings = distributedSettings
	EventDetail         = eventDetail
	EventPage           = eventPage
	EventSummary        = eventSummary
	Incident            = incident
	IncidentExport      = incidentExport
	IncidentPage        = incidentPage
	PrivacyDeleteResult = privacyDeleteResult
	PrivacyExport       = privacyExport
	PrivacySummary      = privacySummary
	Problem             = dashboard.Problem
	RateLimit           = rateLimit
	RateLimitDryRun     = rateLimitDryRun
	RateLimitPage       = rateLimitPage
	ReleaseResult       = releaseResult
	Rule                = ruleset.Rule
	RuleDetail          = ruleset.RuleDetail
	RulePage            = ruleset.RulePage
	RuleRepository      = ruleset.RepositoryView
	RuleRepositoryList  = ruleset.RepositoryList
	RunningBlock        = runningBlock
	ScenarioSetting     = scenarioSetting
	Settings            = settings
	Wave                = wave
	WaveDetail          = waveDetail
	WavePage            = wavePage
)

const AllowedHostsKey = allowedHostsKey

var GeoDBOf = newOverviewGeoDB

// SetStreamCheck shortens the time between two checks of the session of an open stream.
func SetStreamCheck(s *DashboardService, d time.Duration) { s.streamCheckInterval = d }

// SetListenAddress sets what the dashboard takes for its own address in the check of the
// host name. It listens where it did before.
func SetListenAddress(s *DashboardService, address string) { s.listenAddress = address }

// What the tests of `schild dashboard` need.
var (
	SetupCode             = setupCode
	ResetPassword         = resetPassword
	ErrGatewayUnreachable = errGatewayUnreachable
	PrintReset            = printReset
	PrintSetupCode        = printSetupCode
)

type ResetResult = resetResult
