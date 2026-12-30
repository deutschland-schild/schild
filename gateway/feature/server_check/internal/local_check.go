package internal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/checked_hosts"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_check"
)

// ImportLocalReports imports new reports of `schild check` from the report directory
// (read-only: nothing is written there). Invalid files are logged once and
// skipped.
func (m *HostInventory) ImportLocalReports(ctx context.Context) error {
	if !m.Available() {
		return nil
	}
	m.scanLock.Lock()
	m.scannedAt = m.now()
	m.scanLock.Unlock()
	dir := m.settings.ReportDir
	names, err := host_check.List(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	keep := m.settings.KeepReports
	if len(names) > keep {
		names = names[:keep]
	}
	imported := false
	for _, n := range names {
		id := strings.TrimSuffix(n[len("2006-01-02T15:04:05Z-"):], ".json")
		var c int
		if err := m.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM host_reports WHERE report_id = ?", id).Scan(&c); err != nil {
			return err
		}
		if c > 0 {
			// No break: two runs in one second (the first check of an
			// install and a request right after it) sort by their random
			// id, so a new report can stand behind one already imported.
			continue
		}
		p := filepath.Join(dir, n)
		raw, r, err := host_check.ReadReport(p)
		if err == nil && (r.Host.Role != "gateway" || r.ReportID != id) {
			err = errors.New("not a gateway report of this file name")
		}
		if err != nil {
			m.scanLock.Lock()
			seen := m.skippedFiles[n]
			m.skippedFiles[n] = true
			m.scanLock.Unlock()
			if !seen {
				m.log.Warn("local host report skipped", "file", p, "err", err)
			}
			continue
		}
		received := m.now()
		if st, err := os.Stat(p); err == nil {
			received = st.ModTime().UTC()
		}
		if err := m.insertReport(ctx, localHostID, r, raw, received); err != nil {
			return err
		}
		imported = true
	}
	if imported {
		m.localCheckLock.Lock()
		if m.localCheckState == "queued" {
			m.localCheckState = ""
		}
		m.localCheckLock.Unlock()
		return m.dropOldReports(ctx, localHostID, keep)
	}
	return nil
}

// importLocalReportsIfStale looks at most every 5 s (dashboard reads).
func (m *HostInventory) importLocalReportsIfStale(ctx context.Context) {
	m.scanLock.Lock()
	stale := m.now().Sub(m.scannedAt) > 5*time.Second
	m.scanLock.Unlock()
	if stale {
		if err := m.ImportLocalReports(ctx); err != nil {
			m.log.Warn("scan local host reports", "err", err)
		}
	}
}

// importEveryMinute rescans the report directory and expires nonces until ctx ends.
func (m *HostInventory) importEveryMinute(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.importRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// importRound: a report it cannot digest must not take the gateway down.
func (m *HostInventory) importRound(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			m.log.Error("background loop crashed, starts again in a minute (request handling is not affected)",
				"loop", "hosts", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	if err := m.ImportLocalReports(ctx); err != nil && ctx.Err() == nil {
		m.log.Warn("scan local host reports", "err", err)
	}
	m.expireNonces(ctx)
}

// RequestLocalCheck asks for a check of the gateway host ("Jetzt prüfen"). It returns before
// the check has run, and its report is among those of this gateway later. It returns
// ErrCheckRunning or ErrCheckUnavailable when none starts.
func (m *HostInventory) RequestLocalCheck(ctx context.Context) (*checked_hosts.LocalCheck, error) {
	m.localCheckLock.Lock()
	defer m.localCheckLock.Unlock()
	now := m.now()
	if m.localCheckState != "" && now.Sub(m.localCheckRequestedAt) < 15*time.Minute {
		return nil, checked_hosts.ErrCheckRunning
	}
	switch {
	case m.checkInProcess:
		m.localCheckRequestedAt, m.localCheckState = now, "running"
		go m.runLocalCheckInProcess()
		return &checked_hosts.LocalCheck{RequestedAt: now, State: "running"}, nil
	case m.checkTriggerFile != "":
		if st, err := os.Stat(m.checkTriggerFile); err == nil && now.Sub(st.ModTime()) < 15*time.Minute {
			m.localCheckRequestedAt, m.localCheckState = st.ModTime().UTC(), "queued"
			return nil, checked_hosts.ErrCheckRunning
		}
		if err := os.WriteFile(m.checkTriggerFile, []byte(formatTime(now)+"\n"), 0o640); err != nil {
			m.log.Warn("local check trigger file not written", "file", m.checkTriggerFile, "err", err)
			return nil, checked_hosts.ErrCheckUnavailable
		}
		m.localCheckRequestedAt, m.localCheckState = now, "queued"
		return &checked_hosts.LocalCheck{RequestedAt: now, State: "queued"}, nil
	}
	return nil, checked_hosts.ErrCheckUnavailable
}

func (m *HostInventory) runLocalCheckInProcess() {
	defer func() {
		if p := recover(); p != nil {
			m.log.Error("local check panicked", "panic", p)
		}
		m.localCheckLock.Lock()
		m.localCheckState = ""
		m.localCheckLock.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r := host_check.Run(ctx, m.checkEnv, host_check.Options{Role: hc.RoleGateway, SchildVersion: m.checkVersion,
		Previous: host_check.Latest(m.settings.ReportDir), Caddyfile: m.caddyfile})
	b, err := host_check.Marshal(r)
	if err != nil {
		m.log.Error("local check report invalid, not stored", "err", err)
		return
	}
	if _, err := host_check.WriteReport(m.settings.ReportDir, r, b, m.settings.KeepReports); err != nil {
		m.log.Error("local check report not written", "dir", m.settings.ReportDir, "err", err)
		return
	}
	if err := m.ImportLocalReports(ctx); err != nil {
		m.log.Warn("scan local host reports", "err", err)
	}
}
