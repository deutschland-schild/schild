package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/contract/rules"
)

// rulesOfWebsites are the states for the rule repositories that stand in `schild { rules
// { ... } }`, by the website. cfgJSON is a config whose websites are bound (BindWebsites).
//
// The schild handlers of a website, those of handle_errors and of its other site blocks
// too, are asked for the same states: one that names none agrees with the others, and two
// that name different ones are refused.
func rulesOfWebsites(cfgJSON []byte) (map[string]rules.WebsiteStates, error) {
	var config struct {
		Apps struct {
			HTTP map[string]any `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &config); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	of := map[string]rules.WebsiteStates{}
	var refused error
	eachHandler(config.Apps.HTTP, func(handler map[string]any) {
		if handler["handler"] != "schild" || handler["rules"] == nil || refused != nil {
			return
		}
		text, err := json.Marshal(handler["rules"])
		if err != nil {
			refused = err
			return
		}
		var states rules.WebsiteStates
		if err := json.Unmarshal(text, &states); err != nil {
			refused = fmt.Errorf("caddyfile: `schild { rules ... }`: %w", err)
			return
		}
		website, _ := handler["website"].(string)
		if website == "" {
			refused = errors.New("caddyfile: `schild { rules ... }` is in a site block without a host, which is no website of its own: give it one with `schild { name ... }`")
			return
		}
		if other, known := of[website]; known && other != states {
			refused = fmt.Errorf("caddyfile: the website %s has two different `schild { rules ... }`: a website has one, write it once or the same in all of its site blocks", website)
			return
		}
		of[website] = states
	})
	return of, refused
}
