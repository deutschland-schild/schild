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

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcheck"
)

// HostInventory is what this gateway knows of servers: their agents, their reports and the
// findings that are accepted. It lies in tables of schild.db.
type HostInventory struct {
	*ServerCheckState

	// dependencies
	db    *sql.DB
	cfg   func() *config.Site
	log   *slog.Logger
	clock func() time.Time // nil for time.Now

	// Local check ("Jetzt prüfen"): either in-process (schild runs on the
	// host itself) or a trigger file a systemd path unit on the host
	// watches. Neither: the dashboard explains the timer (503).
	checkInProcess   bool
	checkTriggerFile string
	// agentURLOverride overrides the URL shown in the enrolment command
	// (SCHILD_AGENT_URL); default https://<dashboard host or node_name>:<port>.
	agentURLOverride string
	// checkEnv is what an in-process check looks at (tests inject a fixture).
	checkEnv     hostcheck.Env
	checkVersion string

	// instantiated
	certificate    *tls.Certificate // nil without agents
	certificatePin string

	// state
	scanLock     sync.Mutex
	scannedAt    time.Time
	skippedFiles map[string]bool
}

type hostInventoryOptions struct {
	DB      *sql.DB
	Config  func() *config.Site
	DataDir string
	Log     *slog.Logger
	Now     func() time.Time
	// State nil: a new one with DefaultLimits.
	State *ServerCheckState
}

// localHostID is the host id of the gateway itself.
const localHostID = "local"

// openHostInventory creates the tables and loads (or creates) the certificate of the agent
// listener when agents are enabled. The agents of schild.yaml it only checks:
// takeOverAgentsOfConfig takes them over.
func openHostInventory(ctx context.Context, o hostInventoryOptions) (*HostInventory, error) {
	g := newHostInventory(o)
	if _, err := g.db.ExecContext(ctx, hostTablesSchema+acceptedTableSchema); err != nil {
		return nil, fmt.Errorf("hosts: schema: %w", err)
	}
	if !g.Enabled() {
		return g, nil
	}
	if _, _, err := g.cfg().AgentTrust(); err != nil {
		return nil, err
	}
	if hc := g.cfg().HostCheck; *hc.Agents.Enabled {
		cert, err := loadOrCreateCertificate(hc.Agents.TLSCert, hc.Agents.TLSKey, filepath.Join(o.DataDir, "agent-tls"), g.cfg().NodeName)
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
	return &HostInventory{ServerCheckState: u, db: o.DB, cfg: o.Config, log: log.With("part", "hosts"), clock: o.Now,
		skippedFiles: map[string]bool{}, checkEnv: hostcheck.OSEnv{}}
}

func (m *HostInventory) now() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

// Enabled reports whether host_check is configured.
func (m *HostInventory) Enabled() bool { return m.cfg().HostCheck != nil }

// agentsEnabled reports whether the agent listener runs.
func (m *HostInventory) agentsEnabled() bool {
	hc := m.cfg().HostCheck
	return hc != nil && *hc.Agents.Enabled
}

// pin is the sha256 of the certificate of the agent listener.
func (m *HostInventory) pin() string { return m.certificatePin }

func (m *HostInventory) reportsToKeep() int {
	if hc := m.cfg().HostCheck; hc != nil && hc.KeepReports > 0 {
		return hc.KeepReports
	}
	return 30
}

func (m *HostInventory) agentInterval() time.Duration {
	if hc := m.cfg().HostCheck; hc != nil && hc.Agents.IntervalMinutes > 0 {
		return time.Duration(hc.Agents.IntervalMinutes) * time.Minute
	}
	return 24 * time.Hour
}

func (m *HostInventory) reportDir() string {
	if hc := m.cfg().HostCheck; hc != nil && hc.ReportDir != "" {
		return hc.ReportDir
	}
	return hostcheck.DefaultReportDir
}
