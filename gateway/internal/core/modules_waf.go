package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// rules is the module that inspects the requests, nil in a build without it.
func (gw *Gateway) rules() waf.Rules {
	if set := gw.modules.Load(); set != nil {
		return set.rules
	}
	return nil // not wired yet
}
