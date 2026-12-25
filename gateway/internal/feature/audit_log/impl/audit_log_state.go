package impl

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// AuditLogState is the open audit log. It outlives a reload: both configs write into it, and
// the refused calls of the running minute are counted in one place.
type AuditLogState struct {
	*Log

	// instantiated
	streamFile io.Closer // of the setting stream, nil when it is no file

	// state
	keepDays  atomic.Int64 // of the config that started last, 0 is unlimited
	connected sync.Once    // the storage is the same in every config
	opened    bool         // audit.db; only Load touches it, one config after the other
	// lifecycleLock guards the count of the configs that are started. The file closes with the
	// last one: a config that follows starts before the one before it stops.
	lifecycleLock  sync.Mutex
	startedConfigs int
	loops          background_loops.BackgroundLoops
	endLoops       context.CancelFunc
}

// lastStopWait is how long the last Stop waits for the last entries to reach audit.db. Those
// that do not stay in schild.db until the next start.
const lastStopWait = 6 * time.Second

// NewAuditLogState takes the settings of the first config. A reload changes none of them but how
// long entries are kept.
func NewAuditLogState(settings config.AuditLogConfig, c modules.SchildCore) *AuditLogState {
	stream, err := openStream(settings.Stream)
	if err != nil {
		// The copy never holds the gateway back: said once, and the log
		// itself is written.
		c.Log.Error("audit_log.stream cannot be opened: the audit log is written, the copy is not", "stream", settings.Stream, "err", err)
	}
	s := &AuditLogState{loops: background_loops.BackgroundLoops{Log: c.Log}}
	s.keepDays.Store(settings.Days())
	if file, ok := stream.(*os.File); ok && file != os.Stdout {
		s.streamFile = file
	}
	s.Log = newLog(logOptions{Node: c.Settings.NodeName, KeepDays: s.keepDays.Load, Stream: stream, Log: c.Log})
	return s
}

// openStream opens the copy of the audit log: stdout, or a file that is
// appended to (mode 0600: an entry holds addresses and names).
func openStream(target string) (io.Writer, error) {
	switch target {
	case "":
		return nil, nil
	case config.StreamStdout:
		return os.Stdout, nil
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err // and no interface around a nil pointer
	}
	return file, nil
}

// connect is called by every config. The first one comes before anybody writes. The name of this
// gateway in its entries stays the one of that config.
func (s *AuditLogState) connect(database *store.Store, identity cluster.Identity) {
	s.connected.Do(func() {
		s.UseStore(database)
		s.NodeName = identity.NameInEvents(s.NodeName)
	})
}

// load opens audit.db with the first config. Its size never keeps the gateway from starting.
func (s *AuditLogState) load(ctx context.Context, dataDir string) error {
	if s.opened {
		return nil
	}
	if err := s.Open(ctx, filepath.Join(dataDir, audit_log.FileName)); err != nil {
		return fmt.Errorf("open audit log in %s: %w", dataDir, err)
	}
	s.opened = true
	return nil
}

// start is called for each config that starts, stop for each that stops.
func (s *AuditLogState) start(settings config.AuditLogConfig) {
	s.keepDays.Store(settings.Days())
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs++; s.startedConfigs > 1 {
		return
	}
	var ctx context.Context
	ctx, s.endLoops = context.WithCancel(context.Background())
	s.loops.Start(ctx, "audit", s.Run)
}

// stop closes the log with the last config, after a last move.
func (s *AuditLogState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.endLoops()
	if left := s.loops.Wait(lastStopWait); left != nil {
		s.log.Warn("audit log: the last move does not end, audit.db closes without waiting for it", "loops", left)
	}
	if err := s.Destruct(); err != nil {
		s.log.Warn("audit.db did not close", "err", err)
	}
}

// Destruct closes the files for a gateway that never started. Otherwise they are closed
// already, and closing them again does nothing.
func (s *AuditLogState) Destruct() error {
	if s.streamFile != nil {
		_ = s.streamFile.Close()
	}
	return s.Close()
}
