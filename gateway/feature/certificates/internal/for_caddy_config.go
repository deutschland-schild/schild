package internal

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"
)

// hetznerTokenEnv is where the Hetzner module looks when the token of the
// config is empty.
const hetznerTokenEnv = "LIBDNS_HETZNER_TOKEN"

// CheckCaddyConfig refuses Caddy's ACME server and warns about DNS providers without a usable
// token. The factory calls it, because no service exists while a config is checked.
// fillPlaceholders puts the values in place of the placeholders of Caddy, "" for one that has
// none.
func CheckCaddyConfig(next, running []byte, fillPlaceholders func(text string) string) (warnings []string, err error) {
	var config any
	if err := json.Unmarshal(next, &config); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	if hasHandler(config, "acme_server") {
		err = errors.New("caddyfile: acme_server is not available under schild: a gateway obtains certificates and issues none (Caddy's ACME server parses keys and tokens that its clients send, through a library with known flaws, GHSA-mgcc-cww5-fp2q)")
	}
	if running != nil {
		return nil, err // the command has printed the warnings: they are about the Caddyfile alone
	}
	for _, problem := range dnsTokenProblems(config, fillPlaceholders) {
		warnings = append(warnings, problem+"; schild serves the certificates it holds and obtains or renews none that needs this token")
	}
	return warnings, err
}

// hasHandler reports whether a handler of that name appears anywhere in part of a config:
// routes nest in subroutes, handle_response, errors and named routes, so the whole tree is
// searched.
func hasHandler(part any, name string) bool {
	switch part := part.(type) {
	case map[string]any:
		if part["handler"] == name {
			return true
		}
		for _, p := range part {
			if hasHandler(p, name) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(part, func(p any) bool { return hasHandler(p, name) })
	}
	return false
}

// dnsTokenProblems returns one line for each Hetzner DNS provider of config whose API token
// is empty or unusable in this process: a missing file, an environment variable that is not
// set, a token with a space or a line break. Caddy accepts such a config, and the module
// panics when the first order needs the token. No line holds a token.
func dnsTokenProblems(config any, fillPlaceholders func(string) string) []string {
	found := map[string]bool{}
	var visit func(key string, v any)
	visit = func(key string, v any) {
		switch t := v.(type) {
		case map[string]any:
			// challenges.dns.provider of an issuer, apps.tls.dns
			if (key == "provider" || key == "dns") && t["name"] == "hetzner" {
				if p := hetznerTokenProblem(t, fillPlaceholders); p != "" {
					found[p] = true
				}
			}
			for k, c := range t {
				visit(k, c)
			}
		case []any:
			for _, c := range t {
				visit(key, c)
			}
		}
	}
	visit("", config)
	return slices.Sorted(maps.Keys(found))
}

func hetznerTokenProblem(provider map[string]any, fillPlaceholders func(string) string) string {
	raw, _ := provider["api_token"].(string)
	token := fillPlaceholders(raw)
	if token == "" {
		token = os.Getenv(hetznerTokenEnv)
	}
	// Only a placeholder is named, never a token written into the Caddyfile.
	from := ""
	if strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") {
		from = " from " + raw
	}
	switch {
	case token == "":
		return fmt.Sprintf("dns hetzner: the API token%s is empty (file missing or not readable for this user, or the variable is not set)", from)
	case strings.ContainsFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return fmt.Sprintf("dns hetzner: the API token%s holds a space or a line break", from)
	}
	return ""
}
