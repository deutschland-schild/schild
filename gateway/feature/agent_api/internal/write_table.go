package internal

import (
	"net/http"
	"path"
	"strings"
)

// writeTable names the write a call asks for by its path, before a handler ran:
// a call refused for its rate has no handler.
type writeTable struct {
	mux        *http.ServeMux
	operations map[string]string // pattern -> operation
}

func newWriteTable() *writeTable {
	return &writeTable{mux: http.NewServeMux(), operations: map[string]string{}}
}

func (t *writeTable) add(rt route) {
	t.operations[rt.pattern] = rt.operation
	t.mux.HandleFunc(rt.pattern, func(http.ResponseWriter, *http.Request) {})
}

// op is the operation of a write, "" for any other call.
func (t *writeTable) op(r *http.Request) string {
	_, pattern := t.mux.Handler(r)
	return t.operations[pattern]
}

// isWriteCall reports whether r is one of the writes of this API.
func (s *AgentAPIService) isWriteCall(r *http.Request) bool {
	parts := writeParts(r.URL.Path)
	if parts == nil {
		return false
	}
	switch r.Method {
	case http.MethodPut, http.MethodDelete:
		return s.writes.op(r) != "" // routes of modules
	case http.MethodPatch:
		return isRuleRepositoryPatch(parts)
	case http.MethodPost:
		// The table answers for a path the mux would redirect to, too.
		return isPostWrite(parts) || path.Clean(r.URL.Path) == r.URL.Path && s.writes.op(r) != ""
	}
	return false
}

// writeParts splits the path below the API prefix; nil when it holds an
// empty segment.
func writeParts(p string) []string {
	parts := strings.Split(strings.TrimPrefix(p, prefix+"/"), "/")
	for _, p := range parts {
		if p == "" {
			return nil
		}
	}
	return parts
}

// isRuleRepositoryPatch matches /rule-repositories/{repository} and
// /rules/{repository}/{rule}.
func isRuleRepositoryPatch(parts []string) bool {
	return len(parts) == 2 && parts[0] == "rule-repositories" || len(parts) == 3 && parts[0] == "rules"
}

// isPostWrite matches the POST writes of this API itself.
func isPostWrite(parts []string) bool {
	switch {
	case len(parts) == 1:
		return parts[0] == "blocks" || parts[0] == "exceptions"
	case len(parts) == 2 && parts[0] == "firewall":
		return parts[1] == "sync"
	case len(parts) == 3 && parts[0] == "exceptions":
		return parts[2] == "remove"
	case len(parts) == 3 && parts[0] == "incidents":
		return parts[2] == "lift"
	case len(parts) == 3 && parts[0] == "rule-repositories":
		return parts[2] == "sync" || parts[2] == "reset"
	}
	return false
}
