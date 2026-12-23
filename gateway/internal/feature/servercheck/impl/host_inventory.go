package impl

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check"
)

// HostInventory is what this gateway knows of servers: their agents, their reports and the
// findings that are accepted. It lies in tables of schild.db.
type HostInventory struct {
	*ServerCheckState

	// dependencies
	db       *sql.DB
	settings config.ServerCheckConfig
	site     *contractconfig.Site
	log      *slog.Logger
	clock    func() time.Time // nil for time.Now

	// Local check ("Jetzt prüfen"): either in-process (schild runs on the
	// host itself) or a trigger file a systemd path unit on the host
	// watches. Neither: the dashboard explains the timer (503).
	checkInProcess   bool
	checkTriggerFile string
	// agentURLOverride overrides the URL shown in the enrolment command
	// (SCHILD_AGENT_URL); default https://<dashboard host or node_name>:<port>.
	agentURLOverride string
	// checkEnv is what an in-process check looks at (tests inject a fixture).
	checkEnv     host_check.Env
	checkVersion string

	// instantiated
	certificate    *tls.Certificate // nil without agents
	certificatePin string

	// state
	failed       bool // the server check could not start, so there is no Server section
	scanLock     sync.Mutex
	scannedAt    time.Time
	skippedFiles map[string]bool
}

type hostInventoryOptions struct {
	DB       *sql.DB
	Settings config.ServerCheckConfig
	Site     *contractconfig.Site
	DataDir  string
	Log      *slog.Logger
	Now      func() time.Time
	// State nil: a new one with DefaultLimits.
	State *ServerCheckState
}

// localHostID is the host id of the gateway itself.
const localHostID = "local"

// openHostInventory creates the tables and loads (or creates) the certificate of the agent
// listener when agents are enabled. The agents of the config it only checks:
// takeOverAgentsOfConfig takes them over.
func openHostInventory(ctx context.Context, o hostInventoryOptions) (*HostInventory, error) {
	g := newHostInventory(o)
	if _, err := g.db.ExecContext(ctx, hostTablesSchema+acceptedTableSchema); err != nil {
		return nil, fmt.Errorf("hosts: schema: %w", err)
	}
	if err := g.settings.CheckTrust(); err != nil {
		return nil, err
	}
	if agents := g.settings.Agents; agents.Enabled {
		cert, err := loadOrCreateCertificate(agents.TLSCert, agents.TLSKey, filepath.Join(o.DataDir, "agent-tls"), g.site.NodeName)
		if err != nil {
			return nil, fmt.Errorf("agent listener TLS: %w", err)
		}
		g.certificate = cert
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		sum := sha256.Sum256(leaf.Raw)
		g.certificatePin = "sha256:" + hex.EncodeToString(sum[:])
	}
	return g, nil
}

func newHostInventory(o hostInventoryOptions) *HostInventory {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	u := o.State
	if u == nil {
		u = NewServerCheckState(DefaultLimits)
	}
	return &HostInventory{ServerCheckState: u, db: o.DB, settings: o.Settings, site: o.Site, log: log.With("part", "hosts"), clock: o.Now,
		skippedFiles: map[string]bool{}, checkEnv: host_check.OSEnv{}}
}

func (m *HostInventory) now() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

// Available is false after a failure at the start (NewServerCheckService).
func (m *HostInventory) Available() bool { return !m.failed }

// agentsEnabled reports whether the agent listener runs.
func (m *HostInventory) agentsEnabled() bool { return m.Available() && m.settings.Agents.Enabled }

// pin is the sha256 of the certificate of the agent listener.
func (m *HostInventory) pin() string { return m.certificatePin }

func (m *HostInventory) agentInterval() time.Duration {
	return time.Duration(m.settings.Agents.IntervalMinutes) * time.Minute
}
