package impl

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
)

func (s *WAFState) Ready() bool { return s.inspector.Ready() }

func (s *WAFState) Inspect(r *http.Request, request hot_path.InspectRequest) (hot_path.Inspection, error) {
	return s.inspector.Inspect(r, request)
}

// Inspector is the same through every reload. The tests fill its slots.
func (s *WAFState) Inspector() *request_inspection.Inspector { return s.inspector }
