package impl

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedValues are the changed settings. Each field and each rate limit is an entry of its
// own, so two gateways that change different ones both keep their change.
func (m *BehaviourService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{
		{Key: rateLimitsKey, ListID: "id", Take: m.TakeRateLimits},
		// Deeper than any field.
		{Key: runtimeConfigKey, Depth: 8, Take: m.TakeRuntimeConfig},
	}
}

// TakeRateLimits takes the limits of the group in place of those made here.
func (m *BehaviourService) TakeRateLimits(ctx context.Context, old, value []byte) error {
	return m.takeShared(ctx, rateLimitsKey, old, value, func(next *config.BehaviourRuntimeConfig) error {
		next.RateLimits = nil
		if len(value) == 0 {
			return nil
		}
		return json.Unmarshal(value, &next.RateLimits)
	})
}

// TakeRuntimeConfig takes the other settings of the group.
func (m *BehaviourService) TakeRuntimeConfig(ctx context.Context, old, value []byte) error {
	return m.takeShared(ctx, runtimeConfigKey, old, value, func(next *config.BehaviourRuntimeConfig) (err error) {
		*next, err = config.ReadRuntimeConfig(value, next.RateLimits)
		return err
	})
}

// takeShared stores value, which the group has under key, and puts it in force. One that
// does not fit the config here is not stored: the gateway keeps its settings and says so.
func (m *BehaviourService) takeShared(ctx context.Context, key string, old, value []byte, read func(next *config.BehaviourRuntimeConfig) error) error {
	m.runtime.mu.Lock()
	defer m.settingsChanged(ctx)
	defer m.runtime.mu.Unlock()
	next := m.runtime.change.Clone()
	if err := read(&next); err != nil {
		return err
	}
	var stored bool
	err := m.use(next, func(_, _ behaviour.SettingsInForce) error {
		stored = true
		return m.store.Swap(ctx, key, old, value)
	})
	if err != nil && !stored {
		return fmt.Errorf("behaviour settings of the group do not fit the config of this node (config drift): %w", err)
	}
	return err
}
