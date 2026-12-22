package agentapi

import (
	"net/http"
	"strings"
)

// isWriteCall reports whether r is one of the writes of this API.
func isWriteCall(r *http.Request) bool {
	parts := writeParts(r.URL.Path)
	if parts == nil {
		return false
	}
	switch r.Method {
	case http.MethodPut, http.MethodDelete:
		return opOfWrite(r) != "" // routes of modules
	case http.MethodPatch:
		return isRuleRepositoryPatch(parts)
	case http.MethodPost:
		return isPostWrite(parts)
	}
	return false
}

// writeParts splits the path below the API prefix; nil when it holds an
// empty segment.
func writeParts(path string) []string {
	parts := strings.Split(strings.TrimPrefix(path, prefix+"/"), "/")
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

// isPostWrite matches the POST writes of this API.
func isPostWrite(parts []string) bool {
	switch {
	case len(parts) == 1:
		return parts[0] == "blocks" || parts[0] == "exceptions" || parts[0] == "crawlers"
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
