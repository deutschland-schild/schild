// Package gateway_settings is what an operator can set for the gateway itself. Everything
// else lies with a module.
package gateway_settings

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// GatewaySettings stand in the global option schild of the Caddyfile, beside the blocks of the
// modules, and in Caddy's JSON in apps.schild:
//
//	{
//		schild {
//			node_name web-1
//			data_dir /var/lib/schild
//			health 0.0.0.0:8081
//		}
//	}
//
// They hold from the start of the gateway to its end.
type GatewaySettings struct {
	// Profile is production or test. With test nothing is blocked, every source only records
	// what it would block. A release build refuses it.
	Profile string `json:"profile,omitempty"`
	// NodeName is the name of this gateway in the dashboard and the logs. Without it it is the
	// first part of the host name.
	NodeName string `json:"node_name,omitempty"`
	// DataDir is where the gateway keeps its databases, and the certificates unless the
	// Caddyfile has a storage option. Without it the variable SCHILD_DATA_DIR counts, else
	// /var/lib/schild.
	DataDir string `json:"data_dir,omitempty"`
	// Health is the address of a listener that only answers whether the gateway is ready,
	// for a load balancer. Without it there is none.
	Health string `json:"health,omitempty"`
}

// The values of Profile.
const (
	ProfileProduction = "production"
	ProfileTest       = "test"
)

const (
	defaultDataDir = "/var/lib/schild"
	// fallbackNodeName is for a host whose name is no node name.
	fallbackNodeName = "schild-1"
	// dataDirEnv is the variable for a DataDir that is not set.
	dataDirEnv = "SCHILD_DATA_DIR"
)

var nodeName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidNodeName reports whether name can be the name of a gateway.
func ValidNodeName(name string) bool { return nodeName.MatchString(name) }

// NodeNameOf is the name of a gateway on the host with that name.
func NodeNameOf(hostname string) string {
	label, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	if ValidNodeName(label) {
		return label
	}
	return fallbackNodeName
}

// SetDefaults fills in what is not set.
func (s *GatewaySettings) SetDefaults() {
	config_defaults.SetIfZero(&s.Profile, ProfileProduction)
	config_defaults.SetIfZero(&s.DataDir, os.Getenv(dataDirEnv))
	config_defaults.SetIfZero(&s.DataDir, defaultDataDir)
	if s.NodeName == "" {
		hostname, _ := os.Hostname() // "" gives the fallback
		s.NodeName = NodeNameOf(hostname)
	}
}

// Check refuses settings no gateway can run with. Call it after SetDefaults.
func (s *GatewaySettings) Check() error {
	switch {
	case s.Profile != ProfileProduction && s.Profile != ProfileTest:
		return contract.Errf(contract.CodeConfig, "profile: %q is not production or test", s.Profile)
	case s.Profile == ProfileTest && keys.Release:
		return config.ErrTestProfileInRelease
	case !ValidNodeName(s.NodeName):
		return contract.Errf(contract.CodeConfig, "node_name: %q is not a name of lowercase letters, digits and \"-\", at most 63 characters, not starting with \"-\"", s.NodeName)
	}
	if s.Health != "" {
		if _, _, err := net.SplitHostPort(s.Health); err != nil {
			return contract.Errf(contract.CodeConfig, "health: %v", err)
		}
	}
	return nil
}

// Mode is whether the gateway blocks: autoblock, or observe with the profile test (D89).
func (s *GatewaySettings) Mode() string {
	if s.Profile == ProfileTest {
		return config.ModeObserve
	}
	return config.ModeAutoblock
}

// DataDirectory is the absolute path of the data directory: override, else DataDir. Call it
// after SetDefaults.
func (s *GatewaySettings) DataDirectory(override string) string {
	dir := s.DataDir
	if override != "" {
		dir = override
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir // the working directory is gone
}

// ChangedKeys are the settings that differ in next, sorted. Call it after SetDefaults on both.
// The data directory is none of them: a running gateway is found by its directory, so whoever
// looks for it notices another one.
func (s *GatewaySettings) ChangedKeys(next *GatewaySettings) (keys []string) {
	if s.Health != next.Health {
		keys = append(keys, "health")
	}
	if s.NodeName != next.NodeName {
		keys = append(keys, "node_name")
	}
	if s.Profile != next.Profile {
		keys = append(keys, "profile")
	}
	return keys
}

const (
	// DefaultConfigPath is the config of a gateway that names no other.
	DefaultConfigPath = "/etc/schild/Caddyfile"
	// ConfigPathEnv is the variable that names another one.
	ConfigPathEnv = "SCHILD_CONFIG"
)

// ConfigPath is the config every command uses: the flag, else $SCHILD_CONFIG, else
// DefaultConfigPath.
func ConfigPath(flagValue string, getenv func(string) string) string {
	if flagValue != "" {
		return flagValue
	}
	if p := getenv(ConfigPathEnv); p != "" {
		return p
	}
	return DefaultConfigPath
}
