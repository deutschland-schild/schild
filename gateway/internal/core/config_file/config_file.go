// Package config_file reads schild.yaml, for the gateway and for the commands of the host
// that work next to it.
package config_file

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	contractroot "github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
)

// Path is the schild.yaml every command uses: the flag, else $SCHILD_CONFIG, else
// /etc/schild/schild.yaml.
func Path(flagValue string, getenv func(string) string) string {
	if flagValue != "" {
		return flagValue
	}
	if p := getenv(config.SitePathEnv); p != "" {
		return p
	}
	return config.SitePathDefault
}

// Load loads schild.yaml and returns the parsed config and its JSON map. Without a path
// it is $SCHILD_CONFIG, else /etc/schild/schild.yaml.
func Load(path string) (*config.Site, map[string]any, error) {
	return Parse(path, nil)
}

// Parse is Load with b in place of the file's text when b is
// non-nil (nil: read the file). The oversize limit is the one
// config.LoadSite applies.
func Parse(path string, b []byte) (*config.Site, map[string]any, error) {
	path = Path(path, os.Getenv)
	if b == nil {
		var err error
		if b, err = os.ReadFile(path); err != nil {
			return nil, nil, err
		}
	} else if len(b) > contractroot.MaxConfigBytes {
		return nil, nil, contractroot.Errf(contractroot.CodeOversize, "%s: %d bytes", path, len(b))
	}
	cfg, err := config.ParseSite(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	j, err := config.YAMLToJSON(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(j, &m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, m, nil
}

// DataDir resolves the data directory to an absolute path.
func DataDir(cfg *config.Site, override string) string {
	dir := cfg.Storage.Path
	if v := os.Getenv("SCHILD_DATA_DIR"); v != "" {
		dir = v
	}
	if override != "" {
		dir = override
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir // the working directory is gone
}
