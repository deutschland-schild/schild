package impl

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// InitCommand is `schild init`.
var InitCommand = command_line.Command{
	Name: "init", Short: "Writes a starter schild.yaml",
	Long: `  schild init --caddyfile FILE [--caddy-storage DIR] [--config FILE] [--node-name NAME] [--force]
      take the place of a Caddy: write a starter schild.yaml that loads
      your Caddyfile, list the sites that still need
      "import schild" and the commands that copy Caddy's certificates;
      the Caddyfile itself is never changed (schild init -h)
  schild init [--upstream URL] [--config FILE] [--node-name NAME] [--force]
      behind another web server: write a starter schild.yaml for a proxy
      in front of one application; both forms check the
      file like schild preflight and keep an existing one unless --force`,
	Run: runInit,
}

const initUsage = `schild init --caddyfile FILE [--caddy-storage DIR] [--config FILE] [--node-name NAME] [--force]
schild init [--upstream URL] [--config FILE] [--node-name NAME] [--force]

Writes a commented starter schild.yaml. Every rule repository has its own
switch: the OWASP CRS and your own rules block, CrowdSec rules only detect.
The file is checked like "schild
preflight" checks it before it is written. An existing file is kept unless
--force is given.

With --caddyfile schild runs as your Caddy (it is a Caddy distribution
with the WAF module built in): it loads your
Caddyfile and serves your sites itself. init then lists every site of the
Caddyfile, the lines that are still missing ("import schild" per site that
reaches a backend) and the commands that copy Caddy's certificate storage, so
nothing is issued again. init never changes the Caddyfile and copies nothing
itself. The storage is looked for in the Caddyfile, then in
/var/lib/caddy/.local/share/caddy (Caddy package), /data/caddy (official
image) and /root/.local/share/caddy; --caddy-storage names another place.

Without --caddyfile schild is a proxy behind your web server (nginx, Apache,
a load balancer): it listens on 127.0.0.1:8080, so only the web server on
this machine reaches it, and passes every request on to --upstream. The two
flags exclude each other.

The file holds no secrets and is written with mode 0644 (a directory that
has to be created: 0755), so the service user can read it.

Exit codes: 0 written, 1 error or file exists, 2 usage.
`

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, initUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "file to write (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	upstream := fs.String("upstream", defaultUpstream, "URL of your application, as schild reaches it")
	caddyfile := fs.String("caddyfile", "", "your Caddyfile: schild runs as your Caddy (not with --upstream)")
	caddyStorage := fs.String("caddy-storage", "", "Caddy's certificate storage (with --caddyfile; default: the Caddyfile's, else the usual places)")
	nodeName := fs.String("node-name", "", "name of this gateway in the dashboard and logs (default: the host name, else "+fallbackNodeName+")")
	force := fs.Bool("force", false, "replace an existing file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		os.Exit(2)
	}
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if err := flagConflict(set); err != nil {
		fmt.Fprintln(os.Stderr, "schild init:", err)
		os.Exit(2)
	}
	if set["caddyfile"] {
		return takeOverCaddy(os.Stdout, caddyTakeover{Path: caddy_config.SettingsPath(*cfgPath, os.Getenv), Caddyfile: *caddyfile, Storage: *caddyStorage,
			NodeName: *nodeName, Force: *force, Hostname: os.Hostname})
	}
	return writeProxyConfig(os.Stdout, caddy_config.SettingsPath(*cfgPath, os.Getenv), *upstream, *nodeName, *force, os.Hostname)
}

// flagConflict: --caddyfile (schild as your Caddy) and --upstream (schild
// behind a web server) are two different setups, and --caddy-storage belongs
// to the first. set holds the flags given on the command line.
func flagConflict(set map[string]bool) error {
	switch {
	case set["caddyfile"] && set["upstream"]:
		return errors.New("--caddyfile and --upstream exclude each other: with --caddyfile schild runs as your Caddy and the Caddyfile names the backends; with --upstream schild is a proxy behind your web server")
	case set["caddy-storage"] && !set["caddyfile"]:
		return errors.New("--caddy-storage needs --caddyfile")
	}
	return nil
}
