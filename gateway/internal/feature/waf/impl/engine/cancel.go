package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// evaluationCancel stops one transaction's rule evaluation at the next rule or the next
// argument a rule looks at. Coraza has no cancellation of its own and keeps
// evaluating every rule of a phase; without this an evaluation that ran out
// of its time budget kept burning CPU and memory in the background.
//
// Mechanism: Coraza asks the transaction's debug logger for a Debug event
// before every phase, every rule, every variable and every argument it
// evaluates. Each transaction gets its own logger bound to its evaluationCancel; once
// cancelled, that logger panics with ErrCancelled. The state is atomic, so
// cancelling from another goroutine is race free.
type evaluationCancel struct {
	state atomic.Int32 // 0 running, 1 cancelled, 2 finished (never panics again)
	// checks counts the checkpoints passed (tests only use it).
	checks atomic.Int64
	// onCheck runs at every checkpoint (tests only).
	onCheck func(n int64)
}

// cancelRegistry hands an evaluationCancel to the logger Coraza derives for a new
// transaction (Coraza calls Logger.With(tx_id) inside NewTransaction).
type cancelRegistry struct{ byTransactionID sync.Map } // transaction id -> *evaluationCancel

// cancelLogger is the WAF's debug logger. It forwards to inner (no output
// unless SecDebugLog is configured) and, when bound to a transaction,
// checks that transaction's evaluationCancel before every Debug and Trace event.
type cancelLogger struct {
	inner    debuglog.Logger
	registry *cancelRegistry
	cancel   *evaluationCancel
}

// fieldCapture reads one context field (key and string value).
type fieldCapture struct{ key, val string }

const (
	cancelRunning int32 = iota
	cancelRequested
	cancelFinished
)

// Cancel requests the stop. It reports whether the evaluation was still
// running (false after Finish).
func (c *evaluationCancel) Cancel() bool {
	if c == nil {
		return false
	}
	return c.state.CompareAndSwap(cancelRunning, cancelRequested)
}

// Finish disarms the checkpoints. Call it once the goroutine that evaluated
// the transaction has stopped and before Close (Coraza logs from Close).
func (c *evaluationCancel) Finish() {
	if c != nil {
		c.state.Store(cancelFinished)
	}
}

// Cancelled reports whether Cancel was called before Finish.
func (c *evaluationCancel) Cancelled() bool { return c != nil && c.state.Load() == cancelRequested }

// Checks returns the number of checkpoints passed so far.
func (c *evaluationCancel) Checks() int64 {
	if c == nil {
		return 0
	}
	return c.checks.Load()
}

func (c *evaluationCancel) check() {
	if c == nil || c.state.Load() == cancelFinished {
		return
	}
	n := c.checks.Add(1)
	if c.onCheck != nil {
		c.onCheck(n)
	}
	if c.state.Load() == cancelRequested {
		panic(waf.ErrCancelled)
	}
}

// NewTransaction starts a transaction whose evaluation can be cancelled.
func (inst *Instance) NewTransaction() (types.Transaction, waf.Cancel) {
	return inst.newTransaction(nil)
}

func (inst *Instance) newTransaction(onCheck func(int64)) (types.Transaction, *evaluationCancel) {
	c := &evaluationCancel{onCheck: onCheck}
	wo, ok := inst.WAF.(experimental.WAFWithOptions)
	if !ok || inst.cancels == nil {
		return inst.WAF.NewTransaction(), nil
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	id := "sx" + hex.EncodeToString(b[:])
	inst.cancels.byTransactionID.Store(id, c)
	tx := wo.NewTransactionWithOptions(experimental.Options{ID: id})
	inst.cancels.byTransactionID.Delete(id)
	return tx, c
}

func (l cancelLogger) WithOutput(w io.Writer) debuglog.Logger {
	l.inner = l.inner.WithOutput(w)
	return l
}

func (l cancelLogger) WithLevel(lvl debuglog.Level) debuglog.Logger {
	l.inner = l.inner.WithLevel(lvl)
	return l
}

func (l cancelLogger) With(fs ...debuglog.ContextField) debuglog.Logger {
	l.inner = l.inner.With(fs...)
	if l.cancel == nil && l.registry != nil {
		for _, f := range fs {
			fc := &fieldCapture{}
			f(fc)
			if fc.key == "tx_id" {
				if v, ok := l.registry.byTransactionID.Load(fc.val); ok {
					l.cancel = v.(*evaluationCancel)
				}
			}
		}
	}
	return l
}

func (l cancelLogger) Trace() debuglog.Event { l.cancel.check(); return l.inner.Trace() }
func (l cancelLogger) Debug() debuglog.Event { l.cancel.check(); return l.inner.Debug() }
func (l cancelLogger) Info() debuglog.Event  { return l.inner.Info() }
func (l cancelLogger) Warn() debuglog.Event  { return l.inner.Warn() }
func (l cancelLogger) Error() debuglog.Event { return l.inner.Error() }

func (f *fieldCapture) Msg(string) {}
func (f *fieldCapture) Str(k, v string) debuglog.Event {
	f.key, f.val = k, v
	return f
}
func (f *fieldCapture) Err(error) debuglog.Event                     { return f }
func (f *fieldCapture) Bool(string, bool) debuglog.Event             { return f }
func (f *fieldCapture) Int(string, int) debuglog.Event               { return f }
func (f *fieldCapture) Uint(string, uint) debuglog.Event             { return f }
func (f *fieldCapture) Stringer(string, fmt.Stringer) debuglog.Event { return f }
func (f *fieldCapture) IsEnabled() bool                              { return true }

var (
	_ waf.Cancel      = (*evaluationCancel)(nil)
	_ debuglog.Logger = cancelLogger{}
	_ debuglog.Event  = (*fieldCapture)(nil)
)
