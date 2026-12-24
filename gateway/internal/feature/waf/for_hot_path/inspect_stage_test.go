package for_hot_path

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// oneRule is a WAF with a single rule of its own, that blocks in no repository.
type oneRule struct {
	rulesInDetect
	coraza coraza.WAF // nil: no rules yet
}

func newOneRule(t *testing.T) oneRule {
	t.Helper()
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecRule ARGS \"@contains attack\" \"id:1000001,phase:2,pass,log,msg:'Attack'\""))
	if err != nil {
		t.Fatal(err)
	}
	return oneRule{coraza: w}
}

func (oneRule) Probe(*http.Request, time.Duration) (*waf.Analysis, []waf.ProbeHit, error) {
	return nil, nil, errors.ErrUnsupported
}

func (o oneRule) Instance() waf.Instance {
	if o.coraza == nil {
		return nil
	}
	return o
}

func (o oneRule) NewTransaction() (types.Transaction, waf.Cancel) {
	return o.coraza.NewTransaction(), notCancelled{}
}

func (oneRule) Analyze(matched []types.MatchedRule) *waf.Analysis {
	a := &waf.Analysis{}
	for _, m := range matched {
		a.Matches = append(a.Matches, waf.Match{ID: m.Rule().ID(), Source: waf.SourceLocal, Msg: m.Message()})
	}
	return a
}

type notCancelled struct{}

func (notCancelled) Cancel() bool { return true }
func (notCancelled) Finish()      {}

// watchedBody notes when it is closed.
type watchedBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *watchedBody) Close() error {
	b.closed.Store(true)
	return nil
}

// inspect sends a form to the stage, and counts the calls of BodyGone.
func inspect(s *InspectStage, form string) (gone *atomic.Int64, inspection hot_path.Inspection, err error) {
	gone = new(atomic.Int64)
	r := httptest.NewRequest("POST", "/contact?page=2", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	inspection, err = s.Inspect(r, hot_path.InspectRequest{Facts: hot_path.RequestFacts{Start: time.Now()}, Limits: hard_limits.Limits{Body: 1 << 10}, BodyGone: func() { gone.Add(1) }})
	return gone, inspection, err
}

func failureOf(err error) string {
	var evaluation *hot_path.EvaluationError
	if errors.As(err, &evaluation) {
		return evaluation.Failure.String()
	}
	return ""
}

// The place of a body is free as soon as it is read, and not after the rules.
func TestBodyIsClosedBeforeTheRulesReadIt(t *testing.T) {
	s := NewInspectStage(newOneRule(t))
	body := &watchedBody{Reader: strings.NewReader("message=an+attack&name=Kim")}
	closedInTime := false
	s.TestHook = func(phase string) {
		if phase == "body" {
			closedInTime = body.closed.Load()
		}
	}
	r := httptest.NewRequest("POST", "/contact?page=2", body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	gone := 0
	inspection, err := s.Inspect(r, hot_path.InspectRequest{Facts: hot_path.RequestFacts{Start: time.Now()}, Limits: hard_limits.DefaultLimits, BodyGone: func() { gone++ }})
	if err != nil || !closedInTime {
		t.Fatalf("closed before phase 2: %v, %v", closedInTime, err)
	}
	if found := inspection.Findings(); len(found.Rules) != 1 || found.RuleKeys[0] != "1000001" || found.Rules[0].Msg != "Attack" {
		t.Errorf("findings: %+v", found)
	}
	reader, err := inspection.Body()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(reader); string(b) != "message=an+attack&name=Kim" || inspection.BodyBytes() != int64(len(b)) {
		t.Errorf("body %q, %d bytes", b, inspection.BodyBytes())
	}
	if gone != 0 {
		t.Error("the body is gone before Close")
	}
	_ = inspection.Close()
	_ = inspection.Close()
	if gone != 1 {
		t.Errorf("BodyGone was called %d times", gone)
	}
}

// Every way to fail has its own error, an inspection that can be closed, and calls BodyGone
// once.
func TestInspectionsThatFail(t *testing.T) {
	for name, tc := range map[string]struct {
		rules   waf.CalledFromHotPath
		prepare func(*InspectStage)
		form    string
		failure hot_path.EvaluationFailure
		limit   *hard_limits.LimitError // a BodyReadError with this one
	}{
		"no rules": {rules: oneRule{}, failure: hot_path.EvaluationHasNoRules},
		"no slot": {rules: newOneRule(t), prepare: func(s *InspectStage) {
			s.SetEvalLimits(EvalLimits{MaxConcurrent: 1, QueueWait: time.Millisecond})
			_, _ = s.evals.Load().acquire(Cost{})
		}, failure: hot_path.EvaluationFoundNoSlot},
		"a panic":             {rules: newOneRule(t), prepare: func(s *InspectStage) { s.TestHook = func(string) { panic("boom") } }, failure: hot_path.EvaluationBroke},
		"body over the limit": {rules: newOneRule(t), form: "a=" + strings.Repeat("x", 2<<10), limit: hard_limits.ErrBodyTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewInspectStage(tc.rules)
			if tc.prepare != nil {
				tc.prepare(s)
			}
			gone, inspection, err := inspect(s, "a=1"+tc.form)
			var read *hot_path.BodyReadError
			if tc.limit != nil {
				if !errors.As(err, &read) || !errors.Is(read.Err, tc.limit) {
					t.Errorf("got %v, want %v", err, tc.limit)
				}
			} else if failureOf(err) != tc.failure.String() {
				t.Errorf("got %v, want %v", err, tc.failure)
			}
			if inspection == nil {
				t.Fatal("no inspection")
			}
			_ = inspection.Close()
			_ = inspection.Close()
			if n := gone.Load(); n != 1 {
				t.Errorf("BodyGone was called %d times", n)
			}
		})
	}
}

// After a timeout the rules still have the body: it is gone, and its slot free, when they
// have really stopped, and not when the request ends.
func TestBodyIsGoneWhenALateEvaluationStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewInspectStage(newOneRule(t))
		s.SetTimeout(20 * time.Millisecond)
		release := make(chan struct{})
		s.TestHook = func(phase string) {
			if phase == "body" {
				<-release
			}
		}
		gone, inspection, err := inspect(s, "a=1")
		if failureOf(err) != hot_path.EvaluationTookTooLong.String() {
			t.Fatalf("got %v", err)
		}
		_ = inspection.Close()
		synctest.Wait()
		if gone.Load() != 0 || s.EvalStats().InFlight != 1 {
			t.Errorf("while the rules run: %d calls of BodyGone, %d slots taken", gone.Load(), s.EvalStats().InFlight)
		}
		close(release)
		synctest.Wait()
		if gone.Load() != 1 || s.EvalStats().InFlight != 0 {
			t.Errorf("afterwards: %d calls of BodyGone, %d slots taken", gone.Load(), s.EvalStats().InFlight)
		}
	})
}
