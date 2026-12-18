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
	case http.MethodPut:
		return isPortalKeyPut(parts)
	case http.MethodDelete:
		return isPortalKeyDelete(parts)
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

// isPortalKeyPut matches /portal-keys/{key}/websites/{website} and
// /portal-keys/data-from/{website}.
func isPortalKeyPut(parts []string) bool {
	return len(parts) == 4 && parts[0] == "portal-keys" && parts[2] == "websites" ||
		len(parts) == 3 && parts[0] == "portal-keys" && parts[1] == "data-from"
}

// isPortalKeyDelete matches /portal-keys/{key}/websites/{website}.
func isPortalKeyDelete(parts []string) bool {
	return len(parts) == 4 && parts[0] == "portal-keys" && parts[2] == "websites"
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
