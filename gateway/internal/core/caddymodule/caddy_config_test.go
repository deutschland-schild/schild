package caddymodule

import (
	"errors"
	"strings"
)

// The tests of this package run Caddyfiles. core/caddy_config, which makes a config
// out of them, imports this package, so these tests reach it through functions that
// caddy_config_external_test.go sets.

// hetznerTokenEnv is the variable of the token as core/caddy_config knows it.
const hetznerTokenEnv = "LIBDNS_HETZNER_TOKEN"

type IngressOptions struct {
	Caddyfile, Storage, DefaultStorage string
	ExposeServerHeaders                bool
}

type Ingress struct {
	JSON  []byte
	Check CaddyfileCheck
}

type CaddyfileCheck struct {
	Sites            []SiteCheck
	Errors, Warnings []string
}

type SiteCheck struct{ Schild bool }

func (c *CaddyfileCheck) Err() error {
	if len(c.Errors) == 0 {
		return nil
	}
	return errors.New(strings.Join(c.Errors, "; "))
}

var (
	ReadCaddyfile    func(path string) ([]byte, []string, error)
	CheckConfig      func(config []byte, unprotected []string) (CaddyfileCheck, error)
	PrepareIngress   func(IngressOptions) (*Ingress, error)
	ListenAddresses  func(config []byte) ([]string, error)
	DNSTokenProblems func(config []byte) []string
	ValidateIngress  func(ing *Ingress, fallbackDirs ...string) error
)
