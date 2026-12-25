package host_check

import "time"

// Area logs (v0.5, ADR-0011, FEAT-16 addendum "Log-Hygiene"). Read only like
// every other check: it stats files, reads the listed config files (Docker
// daemon.json and the containers' hostconfig.json, journald.conf, logrotate
// configuration, schild's Caddyfile) and the mtime of logrotate's status
// file. It never runs logrotate or docker, never talks to the Docker socket
// and never reads a log file's content. Evidence is paths, sizes, growth and
// booleans; fix_config is rendered only from hc.FixTemplates.
//
// The checks live in logs_runtime.go (entry point of the area, the walk and
// Docker), logs_journald.go (journald size), logs_logrotate.go (logrotate
// and large files) and the formatting helpers of the area in
// logs_format.go.

const areaLogs = "logs"

const (
	kib = int64(1) << 10
	mib = int64(1) << 20
	gib = int64(1) << 30
)

// Bounds of the walk of /var/log (variables for tests).
var (
	logWalkDepth   = 4
	logWalkEntries = 5000
	logWalkBudget  = 200 * time.Millisecond
)

// Thresholds of the spec.
const (
	largeCandidate   = 100 * mib // files at least this big are tracked (growth, logrotate_missing)
	largeLow         = gib       // logs.large_file low
	largeMediumPct   = 5         // logs.large_file medium: over 5 % of the file system
	fillDaysMedium   = 14        // logs.large_file medium: growth fills the fs in under 14 days
	journalMax       = 4 * gib   // journald default cap
	journalMaxPct    = 10        // journald default cap: 10 % of the file system
	dockerLogMedium  = gib       // logs.docker_unbounded medium
	staleAfter       = 48 * time.Hour
	bootGrace        = 2 * time.Hour // logrotate.timer is Persistent=true and catches up after boot
	maxLargeResults  = 50
	maxDeniedResults = 10
	maxContainers    = 1000
)

const (
	fixJournaldRestart = "sudo systemctl restart systemd-journald"
	fixLogrotateApt    = "sudo apt install logrotate"
	fixLogrotateDnf    = "sudo dnf install logrotate"
	fixLogrotateTimer  = "sudo systemctl enable --now logrotate.timer"
	fixLogrotateDebug  = "sudo logrotate -d /etc/logrotate.conf"
)
