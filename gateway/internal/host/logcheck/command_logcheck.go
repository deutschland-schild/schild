package logcheck

import (
	"os"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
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
		loaded, err := caddy_config.LoadModules(path)
		if err != nil {
			return Limits{}, err
		}
		l := DefaultLimits()
		if m, ok := loaded["schild.hot_path"].(hot_path.LimitsBodies); ok {
			l.BodyBytes = m.BodyLimit()
		}
		if m, ok := loaded["schild.waf"].(waf.LimitsEvaluation); ok {
			l.EvalTimeoutMS = int(m.EvalTimeout().Milliseconds())
		}
		return l, nil
	})
}
