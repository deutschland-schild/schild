package internal

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// CheckCaddyConfig refuses `schild { rules ... }` that belongs to no website, and two of one
// website that differ. The factory calls it, because no service exists while a config is
// checked.
func CheckCaddyConfig(of modules.CaddyConfigFor) error {
	if of.Websites == nil {
		return nil // the core refuses the config
	}
	_, err := ownStatesIn(of.Websites.SchildBlocks)
	return err
}

// ownStatesIn are the states for the rule repositories that stand in `schild { rules
// { ... } }`, by the id of the website.
//
// The `schild` of a website, those of handle_errors and of its other site blocks too, are
// asked for the same states: one that names none agrees with the others, and two that name
// different ones are refused.
func ownStatesIn(schildBlocks map[string][]json.RawMessage) (map[string]rules.WebsiteEnforcementModes, error) {
	of := map[string]rules.WebsiteEnforcementModes{}
	for website, blocks := range schildBlocks {
		for _, block := range blocks {
			var own struct {
				Rules rules.WebsiteEnforcementModes `json:"rules"`
			}
			if err := json.Unmarshal(block, &own); err != nil {
				return nil, fmt.Errorf("caddyfile: `schild { rules ... }`: %w", err)
			}
			if own.Rules.IsZero() {
				continue
			}
			if website == "" {
				return nil, errors.New("caddyfile: `schild { rules ... }` is in a site block without a host, which is no website of its own: give it one with `schild { name ... }`")
			}
			if other, known := of[website]; known && other != own.Rules {
				return nil, fmt.Errorf("caddyfile: the website %s has two different `schild { rules ... }`: a website has one, write it once or the same in all of its site blocks", website)
			}
			of[website] = own.Rules
		}
	}
	return of, nil
}
