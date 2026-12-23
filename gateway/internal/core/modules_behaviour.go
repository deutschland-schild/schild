package core

import (
	"context"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// What the gateway does for the module schild.behaviour, and without it.

const behaviourModule = "schild.behaviour"

// behaviour is the module of the config as the core asks it for its settings, nil without
// it.
func (set *moduleSet) behaviour() behaviour.KeepsSettings {
	m, _ := set.gate.Behaviour.(behaviour.KeepsSettings)
	return m
}

// behaviourInForce are the settings the module applies, nil without it.
func (gw *Gateway) behaviourInForce() *behaviour.SettingsInForce {
	set := gw.modules.Load()
	if set == nil || set.behaviour() == nil {
		return nil
	}
	s := set.behaviour().Settings()
	return &s
}

// droppedOfBehaviour asks the module, with its settings in the config at path, for a command
// that runs next to the gateway. A build without it has nothing to say.
func droppedOfBehaviour(ctx context.Context, st *store.Store, path string) ([]string, error) {
	m, _ := caddymodule.Modules()[behaviourModule].(behaviour.ReadsStoredSettings)
	if m == nil {
		return nil, nil
	}
	if err := config_file.ModuleSettings(path, strings.TrimPrefix(behaviourModule, "schild."), m); err != nil {
		return nil, err
	}
	return m.DroppedSettings(ctx, st), nil
}
