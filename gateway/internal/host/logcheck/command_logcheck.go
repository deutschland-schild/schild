package logcheck

import (
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// LogcheckCommand is `schild logcheck`: access logs against the hard limits, before
// schild goes in front of a site (concept 23 §2, FEAT-03).
var LogcheckCommand = command_line.Command{
	Name: "logcheck", Short: "Checks access logs against the hard limits",
	Long: `  schild logcheck [-format auto|combined|combined-rl|nginx-json|apache-check|caddy] [--json] [SITE=]FILE ...
      access logs vs. the hard limits, per site; no IPs unless --show-ips`,
	Run: runLogcheck,
}

func runLogcheck(args []string) error {
	return Main(args, os.Stdin, os.Stdout, os.Stderr, func(path string) (Limits, error) {
		cfg, _, err := caddy_config.LoadSettings(path)
		if err != nil {
			return Limits{}, err
		}
		l := DefaultLimits()
		l.BodyBytes = int64(cfg.WAF.RequestBodyLimitBytes)
		l.EvalTimeoutMS = cfg.WAF.EvalTimeoutMS
		return l, nil
	})
}
