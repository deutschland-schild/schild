// Package routes is the contract for declarative, cluster-replicated ingress
// routes (ClassRoutes). Each route is strictly validated so it can be rendered
// into Caddyfile site blocks without injection risk.
package routes

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract"
)

// TLS modes for a declarative route.
const (
	TLSAuto     = "auto"
	TLSOnDemand = "on_demand"
	TLSOff      = "off"
)

// Limits of a declarative route.
const (
	MaxIDLen        = 64
	MaxHosts        = 64
	MaxHostLen      = 253
	MaxUpstreams    = 16
	MaxUpstreamLen  = 256
	MaxHealthURILen = 256
	// MaxEncodedLen bounds the JSON of one route, in bytes. The bounds of
	// the fields keep a route as Go writes it below it; it is checked on its
	// own so that a route that passes always fits a record of the group
	// (contract/cluster MaxData), whatever field is added later. A reader
	// of a record measures the decoded data of the record as it is
	// (cluster.DecodeRoute), which a second reader can do exactly; Validate
	// measures the JSON this package writes, which is that data for every
	// record a gateway writes.
	MaxEncodedLen = 32 << 10
)

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	hostRE = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?$`)
	// upstreamRE is the form of an upstream (contracts/cluster.md, section
	// 4a): the scheme in any case, a name or an IPv6 address in brackets,
	// an optional port. An upstream has at most MaxUpstreamLen bytes as a
	// whole, which validateUpstream checks first. The rule is written out
	// so that every reader of a record decides the same, whatever its URL
	// library does.
	// It does not say that the address can be dialled: Caddy decides that.
	upstreamRE = regexp.MustCompile(`^[Hh][Tt][Tt][Pp][Ss]?://([A-Za-z0-9._-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?$`)
)

// ValidID reports whether s is a route id.
func ValidID(s string) bool { return idRE.MatchString(s) }

// Route is one declarative ingress route replicated across a cluster.
type Route struct {
	ID                  string   `json:"id"`
	Hosts               []string `json:"hosts"`
	Upstreams           []string `json:"upstreams"`
	Schild              *bool    `json:"schild,omitempty"`
	TLS                 string   `json:"tls,omitempty"`
	UpstreamTLSInsecure bool     `json:"upstream_tls_insecure,omitempty"`
	PreserveHost        *bool    `json:"preserve_host,omitempty"`
	ForwardRealIP       *bool    `json:"forward_real_ip,omitempty"`
	HealthURI           string   `json:"health_uri,omitempty"`
}

// SchildOn reports whether Schild protection is enabled for this route (default true).
func (r Route) SchildOn() bool { return r.Schild == nil || *r.Schild }

// PreserveHostOn reports whether the original Host header is forwarded (default true).
func (r Route) PreserveHostOn() bool { return r.PreserveHost == nil || *r.PreserveHost }

// ForwardRealIPOn reports whether X-Real-IP is set from {remote_host} (default true).
func (r Route) ForwardRealIPOn() bool { return r.ForwardRealIP == nil || *r.ForwardRealIP }

// EffectiveTLS returns the normalized TLS mode (default "auto").
func (r Route) EffectiveTLS() string {
	if r.TLS == "" {
		return TLSAuto
	}
	return r.TLS
}

// Validate checks every field of r against strict syntax and safety bounds.
func (r Route) Validate() error {
	if !idRE.MatchString(r.ID) {
		return contract.Errf(contract.CodeSchema, "route.id %q: must match %s", r.ID, idRE.String())
	}
	if len(r.Hosts) == 0 || len(r.Hosts) > MaxHosts {
		return contract.Errf(contract.CodeSchema, "route %q: hosts must have 1..%d entries", r.ID, MaxHosts)
	}
	seenHost := make(map[string]struct{}, len(r.Hosts))
	for _, h := range r.Hosts {
		if len(h) == 0 || len(h) > MaxHostLen || !hostRE.MatchString(h) {
			return contract.Errf(contract.CodeSchema, "route %q: invalid host %q", r.ID, h)
		}
		if _, dup := seenHost[h]; dup {
			return contract.Errf(contract.CodeSchema, "route %q: duplicate host %q", r.ID, h)
		}
		seenHost[h] = struct{}{}
	}
	if len(r.Upstreams) == 0 || len(r.Upstreams) > MaxUpstreams {
		return contract.Errf(contract.CodeSchema, "route %q: upstreams must have 1..%d entries", r.ID, MaxUpstreams)
	}
	for _, raw := range r.Upstreams {
		if err := validateUpstream(r.ID, raw); err != nil {
			return err
		}
	}
	switch r.EffectiveTLS() {
	case TLSAuto, TLSOnDemand, TLSOff:
	default:
		return contract.Errf(contract.CodeSchema, "route %q: invalid tls mode %q", r.ID, r.TLS)
	}
	if r.HealthURI != "" {
		if len(r.HealthURI) > MaxHealthURILen || !strings.HasPrefix(r.HealthURI, "/") || hasUnsafeTokenChars(r.HealthURI) {
			return contract.Errf(contract.CodeSchema, "route %q: invalid health_uri %q", r.ID, r.HealthURI)
		}
	}
	if raw, err := json.Marshal(r); err != nil || len(raw) > MaxEncodedLen {
		return contract.Errf(contract.CodeSchema, "route %q: larger than %d bytes as JSON", r.ID, MaxEncodedLen)
	}
	return nil
}

func validateUpstream(id, raw string) error {
	// The length first, in bytes: the bound of the API schema, and the
	// grammar below is never run over a long text.
	if len(raw) > MaxUpstreamLen {
		return contract.Errf(contract.CodeSchema, "route %q: an upstream has %d bytes, more than %d", id, len(raw), MaxUpstreamLen)
	}
	m := upstreamRE.FindStringSubmatch(raw)
	if m == nil {
		return contract.Errf(contract.CodeSchema, "route %q: upstream %q must be http(s)://host[:port]", id, raw)
	}
	if host := m[1]; host[0] == '[' {
		if a, err := netip.ParseAddr(host[1 : len(host)-1]); err != nil || !a.Is6() {
			return contract.Errf(contract.CodeSchema, "route %q: upstream %q: no IPv6 address in the brackets", id, raw)
		}
	}
	return nil
}

func hasUnsafeTokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == '{' || c == '}' || c == '"' || c == '\'' || c == '`' || c == '\\' || c == '#' || c == ';' {
			return true
		}
	}
	return false
}

// CheckHostConflicts returns an error if two different routes claim the same host.
func CheckHostConflicts(all []Route) error {
	owner := make(map[string]string, len(all)*2)
	for _, r := range all {
		for _, h := range r.Hosts {
			if prev, ok := owner[h]; ok && prev != r.ID {
				return contract.Errf(contract.CodeConfig, "host %q is claimed by both route %q and %q", h, prev, r.ID)
			}
			owner[h] = r.ID
		}
	}
	return nil
}

// RenderCaddyfile renders routes into deterministic Caddyfile site blocks.
// Callers must validate each route before calling RenderCaddyfile.
func RenderCaddyfile(all []Route) string {
	if len(all) == 0 {
		return ""
	}
	sorted := make([]Route, len(all))
	copy(sorted, all)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	var b strings.Builder
	for i, r := range sorted {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("# schild-route: ")
		b.WriteString(r.ID)
		b.WriteByte('\n')

		tlsMode := r.EffectiveTLS()
		addrs := make([]string, len(r.Hosts))
		for j, h := range r.Hosts {
			if tlsMode == TLSOff {
				addrs[j] = "http://" + h
			} else {
				addrs[j] = h
			}
		}
		b.WriteString(strings.Join(addrs, ", "))
		b.WriteString(" {\n")
		if tlsMode == TLSOnDemand {
			b.WriteString("\ttls {\n\t\ton_demand\n\t}\n")
		}
		if r.SchildOn() {
			b.WriteString("\tschild\n")
		}
		fmt.Fprintf(&b, "\treverse_proxy %s {\n", strings.Join(r.Upstreams, " "))
		if r.ForwardRealIPOn() {
			b.WriteString("\t\theader_up X-Real-IP {remote_host}\n")
		}
		if !r.PreserveHostOn() {
			b.WriteString("\t\theader_up Host {upstream_hostport}\n")
		}
		if r.HealthURI != "" {
			fmt.Fprintf(&b, "\t\thealth_uri %s\n", r.HealthURI)
		}
		if r.UpstreamTLSInsecure {
			b.WriteString("\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n")
		}
		b.WriteString("\t}\n")
		b.WriteString("}\n")
	}
	return b.String()
}
