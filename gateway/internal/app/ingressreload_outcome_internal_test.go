package app

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// logIngressOutcome logs the refusal of an IngressNotStored error and nothing
// else: the Caddyfile runs and is not stored, so it must not also say that it
// was reloaded or unchanged, nor log the warnings of the check (adversarial
// review; the missing return fell through to the outcome lines).
func TestLogIngressOutcomeNotStoredLogsOnlyTheError(t *testing.T) {
	Parallel(t)
	var buf bytes.Buffer
	a := &App{log: slog.New(slog.NewTextHandler(&buf, nil))}
	res := IngressReload{Warnings: []string{"a warning of the check"}, Websites: 2}
	err := refused(IngressNotStored, errors.New("the data directory refused the write"))
	a.logIngressOutcome(res, err, ingressLog{caddyfile: "/etc/schild/Caddyfile", sent: true})
	out := buf.String()
	if !strings.Contains(out, "ingress: the Caddyfile runs and is not stored") {
		t.Errorf("expected the not stored error entry, got %q", out)
	}
	for _, unwanted := range []string{"Caddyfile reloaded", "Caddyfile unchanged", "level=WARN"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in log %q", unwanted, out)
		}
	}
}

// A refusal with another code logs its own entry and nothing else either.
func TestLogIngressOutcomeOtherErrorLogsOnlyTheError(t *testing.T) {
	Parallel(t)
	var buf bytes.Buffer
	a := &App{log: slog.New(slog.NewTextHandler(&buf, nil))}
	res := IngressReload{Warnings: []string{"a warning of the check"}}
	err := refused(IngressCaddyRefused, errors.New("caddy said no"))
	a.logIngressOutcome(res, err, ingressLog{caddyfile: "/etc/schild/Caddyfile"})
	out := buf.String()
	if !strings.Contains(out, "the Caddyfile was not reloaded") {
		t.Errorf("expected the not reloaded error entry, got %q", out)
	}
	for _, unwanted := range []string{"Caddyfile reloaded", "Caddyfile unchanged", "level=WARN", "a warning of the check"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in log %q", unwanted, out)
		}
	}
}

// A successful load logs the outcome, and the warnings of the check before it.
func TestLogIngressOutcomeSuccessLogsWarningsAndReloaded(t *testing.T) {
	Parallel(t)
	var buf bytes.Buffer
	a := &App{log: slog.New(slog.NewTextHandler(&buf, nil))}
	res := IngressReload{Warnings: []string{"a warning of the check"}, Websites: 3}
	a.logIngressOutcome(res, nil, ingressLog{caddyfile: "/etc/schild/Caddyfile", sent: true})
	out := buf.String()
	if !strings.Contains(out, "a warning of the check") || !strings.Contains(out, "Caddyfile reloaded") {
		t.Errorf("expected the warning and the reloaded entry, got %q", out)
	}
}
