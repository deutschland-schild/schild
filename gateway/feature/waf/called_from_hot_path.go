package waf

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request. It checks a request and its body with
// rules. The hot path decides what follows from it: a request that could not be inspected never
// reaches the website.
type CalledFromHotPath interface {
	// Ready: there are rules. A request that comes before is refused, and nobody reads its
	// body.
	Ready() bool
	// Inspect reads r.Body, which the hot path has put its guard around, within the limits
	// of the request. It reads on the goroutine of the caller, and closes r.Body as soon as
	// it needs no more of it: the next body gets its place then, not after the rules.
	//
	// It returns a *hot_path.BodyReadError or a *hot_path.EvaluationError when it could not
	// inspect the request. The Inspection is never nil, also with an error, and the hot path
	// always closes it.
	Inspect(r *http.Request, request hot_path.InspectRequest) (hot_path.Inspection, error)
}

// NoWAF inspects nothing and says so with an error, so that a wiring error lets nothing pass.
// Without rules only the operator can let requests pass, by switching every rule repository off.
// The hot path then holds the body itself.
var NoWAF CalledFromHotPath = noWAF{}

type noWAF struct{}

func (noWAF) Ready() bool { return false }

func (noWAF) Inspect(_ *http.Request, request hot_path.InspectRequest) (hot_path.Inspection, error) {
	return &notInspected{bodyGone: request.BodyGone}, &hot_path.EvaluationError{Failure: hot_path.EvaluationHasNoRules}
}

type notInspected struct{ bodyGone func() }

func (*notInspected) Findings() hot_path.InspectionFindings { return hot_path.InspectionFindings{} }

func (*notInspected) Parameters() []string { return nil }

func (*notInspected) Body() (io.Reader, error) { return nil, errBodyNotRead }

func (*notInspected) BodyBytes() int64 { return 0 }

func (*notInspected) Duration() time.Duration { return 0 }

func (i *notInspected) Close() error {
	if i.bodyGone != nil {
		i.bodyGone()
		i.bodyGone = nil
	}
	return nil
}

var errBodyNotRead = errors.New("nobody has read the body")

var (
	_ hot_path.Inspection = (*notInspected)(nil)
	_ CalledFromHotPath   = noWAF{}
)
