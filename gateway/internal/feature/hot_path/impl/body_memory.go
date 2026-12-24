package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
)

// spoolScanEvery is how often the temp files of bodies are measured
// (contracts/body-limits.md section 6: never on a request path).
const spoolScanEvery = 10 * time.Second

// measureSpool keeps schild_body_spool_bytes current.
func (s *HotPathState) measureSpool(ctx context.Context) {
	dir := body_temp.Dir(s.dataDir)
	scan := func() { s.metrics.BodySpoolBytes.Set(float64(body_temp.Bytes(dir))) }
	scan()
	every(ctx, spoolScanEvery, scan)
}

// bodyMemory is the memory max_in_flight is derived from: the container limit
// or the machine, or GOMEMLIMIT when the operator set it (0: unknown).
func bodyMemory(m memlimit.Result) int64 {
	if m.Source == memlimit.SourceEnv {
		return m.Limit
	}
	return m.Total
}
