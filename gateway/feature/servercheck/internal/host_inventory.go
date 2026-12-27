package internal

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

	"github.com/deutschland-schild/schild/gateway/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/feature/servercheck/internal/host_check"
)

// HostInventory is what this gateway knows of servers: their agents, their reports and the
// findings that are accepted. It lies in tables of schild.db.
type HostInventory struct {
	*ServerCheckState

	// dependencies
	db       *sql.DB // schild.db, from Connect
	settings config.ServerCheckConfig
	nodeName string
	// caddyfile that runs, "" when schild does not know it.
	caddyfile string
	dataDir   string
	log       *slog.Logger
	clock     func() time.Time // nil for time.Now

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
	Settings  config.ServerCheckConfig
	NodeName  string
	Caddyfile string
	DataDir   string
	Log       *slog.Logger
	Now       func() time.Time
	// State nil: a new one with DefaultLimits.
	State *ServerCheckState
}

// localHostID is the host id of the gateway itself.
const localHostID = "local"

func newHostInventory(o hostInventoryOptions) *HostInventory {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	u := o.State
	if u == nil {
		u = NewServerCheckState(DefaultLimits)
	}
	return &HostInventory{ServerCheckState: u, settings: o.Settings, nodeName: o.NodeName, caddyfile: o.Caddyfile, dataDir: o.DataDir, log: log.With("part", "hosts"), clock: o.Now,
		skippedFiles: map[string]bool{}, checkEnv: host_check.OSEnv{}}
}

// open creates the tables and loads (or creates) the certificate of the agent
// listener when agents are enabled. The agents of the config it only checks:
// takeOverAgentsOfConfig takes them over.
func (m *HostInventory) open(ctx context.Context) error {
	if _, err := m.db.ExecContext(ctx, hostTablesSchema+acceptedTableSchema); err != nil {
		return fmt.Errorf("hosts: schema: %w", err)
	}
	if err := m.settings.CheckTrust(); err != nil {
		return err
	}
	if agents := m.settings.Agents; agents.Enabled {
		cert, err := loadOrCreateCertificate(agents.TLS.CertFile, agents.TLS.KeyFile, filepath.Join(m.dataDir, "agent-tls"), m.nodeName)
		if err != nil {
			return fmt.Errorf("agent listener TLS: %w", err)
		}
		m.certificate = cert
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		sum := sha256.Sum256(leaf.Raw)
		m.certificatePin = "sha256:" + hex.EncodeToString(sum[:])
	}
	return nil
}

func (m *HostInventory) now() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

// Available is false after a failure at the start (ServerCheckService.Load). Then
// no other method may be called.
func (m *HostInventory) Available() bool { return !m.failed }

// agentsEnabled reports whether the agent listener runs.
func (m *HostInventory) agentsEnabled() bool { return m.Available() && m.settings.Agents.Enabled }

// pin is the sha256 of the certificate of the agent listener.
func (m *HostInventory) pin() string { return m.certificatePin }

func (m *HostInventory) agentInterval() time.Duration {
	return time.Duration(m.settings.Agents.IntervalMinutes) * time.Minute
}
