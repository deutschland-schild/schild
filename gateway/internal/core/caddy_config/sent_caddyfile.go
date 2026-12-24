package caddy_config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
)

// The builds 0.1.0-alpha.8 to 0.1.0-alpha.17 kept a Caddyfile of their own in
// the data directory: the one `schild ingress load` sent, and the one with the
// routes. While it was there they ran it in place of ingress.caddyfile. This
// build reads ingress.caddyfile only. This file is about the upgrade and goes
// once nobody comes from such a build.

func sentCaddyfilePath(dataDir string) string {
	return filepath.Join(dataDir, "ingress", "sent.caddyfile")
}

// ErrKeptCaddyfile: the kept Caddyfile differs from ingress.caddyfile.
var ErrKeptCaddyfile = errors.New("an older version of schild ran a Caddyfile of its own")

// SiteBlocksOrRefusal is ReadSiteBlocksOfModules for whoever reads the Caddyfile of cfg.
// ErrKeptCaddyfile refuses the Caddyfile; any other error means that it is
// served without the site blocks of the modules that error names.
func SiteBlocksOrRefusal(cfg *config.Site, dataDir string) (SiteBlocksOfModules, error) {
	if _, err := checkSentCaddyfile(cfg, dataDir); errors.Is(err, ErrKeptCaddyfile) {
		return nil, err
	}
	added, err := ReadSiteBlocksOfModules(dataDir)
	if err != nil {
		return added, fmt.Errorf("%w. The Caddyfile is taken without them", err)
	}
	return added, nil
}

// checkSentCaddyfile looks for a kept Caddyfile. It is refused when it holds
// other websites than ingress.caddyfile: the gateway must not switch from one
// to the other without a word. found: there is one, and nothing is lost
// without it.
func checkSentCaddyfile(cfg *config.Site, dataDir string) (found bool, err error) {
	path := sentCaddyfilePath(dataDir)
	kept, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("the Caddyfile an older version of schild kept: %w", err)
	}
	text, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return false, err
	}
	added, _ := ReadSiteBlocksOfModules(dataDir) // unreadable: the blocks count as the operator's
	same := func(ofModule string) bool {
		base, _ := splitRoutes(kept, ofModule)
		return bytes.Equal(bytes.TrimSpace(base), bytes.TrimSpace(text))
	}
	if !same("") && !slices.ContainsFunc(slices.Collect(maps.Values(added)), same) {
		return false, fmt.Errorf("%w: %s in place of %s. The two differ. This version reads only %s. Decide which one holds. To keep the websites that ran: copy the kept file over %s, without the part that starts at a line \"# schild-route\". To take %s as it is: move the kept file away. Then start schild again",
			ErrKeptCaddyfile, path, cfg.Ingress.Caddyfile, cfg.Ingress.Caddyfile, cfg.Ingress.Caddyfile, cfg.Ingress.Caddyfile)
	}
	return true, nil
}

// DropSentCaddyfile removes a kept Caddyfile at the start (checkSentCaddyfile),
// with what an unfinished load of an older version left next to it.
func DropSentCaddyfile(cfg *config.Site, dataDir string, log *slog.Logger) error {
	found, err := checkSentCaddyfile(cfg, dataDir)
	if err != nil {
		return err
	}
	dir := filepath.Dir(sentCaddyfilePath(dataDir))
	staged, _ := filepath.Glob(filepath.Join(dir, ".sent-*"))
	for _, f := range staged {
		_ = os.Remove(f)
	}
	if !found {
		return nil
	}
	if err := os.Remove(sentCaddyfilePath(dataDir)); err != nil {
		return fmt.Errorf("the Caddyfile an older version of schild kept: %w", err)
	}
	_ = os.Remove(dir) // when it is empty
	log.Info("the Caddyfile an older version of schild kept is removed, it held nothing that is not in ingress.caddyfile or the routes", "file", sentCaddyfilePath(dataDir))
	return nil
}

// The part of the kept Caddyfile that schild wrote starts with a header line: the
// site blocks of the routes follow it to the end of the text. The line
// carries the SHA-256 of everything behind it, so that only a text schild
// wrote is taken for one: a comment of the operator that looks like the
// line, or blocks that were changed by hand, stay part of the Caddyfile.
// routeMark starts each block (contract/routes).
const (
	routesHeaderStart = "# schild-routes: sha256="
	routesHeaderEnd   = " the site blocks below are the declarative routes of this gateway. schild writes them, a change here is lost.\n"
	routeMark         = "# schild-route: "
)

// routesHeader is the header line for the blocks rendered.
func routesHeader(rendered string) string {
	sum := sha256.Sum256([]byte(rendered))
	return routesHeaderStart + hex.EncodeToString(sum[:]) + routesHeaderEnd
}

// splitRoutes cuts a kept Caddyfile into the text
// before the routes and the blocks of the routes; generated is nil when
// there are none. The blocks are known by the header line whose digest is
// the digest of the text behind it. A build before the header line put the
// blocks behind the Caddyfile as they are: such blocks are known only when
// they are, byte for byte, legacyRoutes, the routes this gateway holds. Everything else is the Caddyfile of the operator.
func splitRoutes(text []byte, legacyRoutes string) (base, generated []byte) {
	at, skip := -1, 0
	for from := 0; from < len(text); {
		i := lineIndex(text[from:], []byte(routesHeaderStart))
		if i < 0 {
			break
		}
		i += from
		end := bytes.IndexByte(text[i:], '\n')
		if end < 0 {
			break
		}
		next := i + end + 1
		if next < len(text) && string(text[i:next]) == routesHeader(string(text[next:])) {
			at, skip = i, next-i
			break
		}
		from = next
	}
	if at < 0 && legacyRoutes != "" && bytes.HasSuffix(text, []byte(legacyRoutes)) {
		if i := len(text) - len(legacyRoutes); i == 0 || text[i-1] == '\n' {
			at = i
		}
	}
	if at < 0 {
		return text, nil
	}
	base, generated = text[:at], text[at+skip:]
	// The empty line between the two.
	if bytes.HasSuffix(base, []byte("\n\n")) {
		base = base[:len(base)-1]
	}
	return base, generated
}

// lineIndex is the index of the first line of text that starts with prefix,
// below zero when there is none.
func lineIndex(text, prefix []byte) int {
	if bytes.HasPrefix(text, prefix) {
		return 0
	}
	if i := bytes.Index(text, append([]byte("\n"), prefix...)); i >= 0 {
		return i + 1
	}
	return -1
}
