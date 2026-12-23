package impl

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
)

// The config version covers the settings of the group, which are no part of schild.yaml:
// other peers show as a difference, the own address does not.
func TestConfigVersionCoversTheSettingsOfTheGroup(t *testing.T) {
	version := func(settings config.ClusterConfig) string {
		return groupConfigVersion(withClusterSettings([]byte("node_name: web\nprofile: production\n"), settings), "")
	}
	one := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.1:8790", Peers: []string{"10.0.0.1:8790", "10.0.0.2:8790"}})
	if two := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.2:8790", Peers: []string{"10.0.0.2:8790", "10.0.0.1:8790"}}); two != one {
		t.Error("two nodes with the same peers differ")
	}
	if other := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.1:8790", Peers: []string{"10.0.0.3:8790"}}); other == one {
		t.Error("other peers do not show")
	}
}
