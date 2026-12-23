package core

import (
	"encoding/json"
	"fmt"
	"os"

	contractroot "github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/config"
)

// LoadConfig loads schild.yaml and returns the parsed config and its JSON map.
func LoadConfig(path string) (*config.Site, map[string]any, error) {
	return loadConfig(path, nil)
}

// loadConfig is LoadConfig with b in place of the file's text when b is
// non-nil (nil: read the file, as before). The oversize limit is the one
// config.LoadSite applies.
func loadConfig(path string, b []byte) (*config.Site, map[string]any, error) {
	if path == "" {
		path = os.Getenv(config.SitePathEnv)
	}
	if path == "" {
		path = config.SitePathDefault
	}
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

// DataDirFor resolves the data directory of the schild.yaml at path with b as
// its text (nil: read the file), without building a Gateway: it is core.DataDir
// (SCHILD_DATA_DIR, else storage.path) over the parsed config. The Caddy
// plugin uses it to claim TMPDIR before core.NewGateway and to key its pool.
func DataDirFor(path string, b []byte, override string) string {
	return dataDirFor(path, b, override, os.ReadFile)
}

// dataDirFor is DataDirFor with an injectable reader (tests).
func dataDirFor(path string, b []byte, override string, read func(string) ([]byte, error)) string {
	if override != "" {
		return override
	}
	if v := os.Getenv("SCHILD_DATA_DIR"); v != "" {
		return v
	}
	if b == nil && path != "" {
		if raw, err := read(path); err == nil {
			b = raw
		}
	}
	if cfg, err := config.ParseSite(b); err == nil {
		return cfg.Storage.Path
	}
	return ""
}
