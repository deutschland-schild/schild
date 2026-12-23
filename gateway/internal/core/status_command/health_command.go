package status_command

import (
	"flag"
	"fmt"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
)

// HealthCommand is `schild health`.
var HealthCommand = command_line.Command{
	Name: "health", Short: "Answers whether schild is ready (container health check)",
	Long: `  schild health [--url http://127.0.0.1:9101/readyz]
      exit 0 when ready (container health check)`,
	Run: runHealth,
}

func runHealth(args []string) error {
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:9101/readyz", "readiness URL")
	_ = fs.Parse(args)
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(*url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", resp.Status)
	}
	return nil
}
