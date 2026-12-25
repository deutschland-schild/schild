package impl

import (
	"encoding/json"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
)

// The config version covers the settings of the group: other peers show as a
// difference, what each node has for itself does not.
func TestConfigVersionCoversTheSettingsOfTheGroup(t *testing.T) {
	version := func(settings config.ClusterConfig) string {
		cluster, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		return groupConfigVersion([]byte(`{"node_name":"`+settings.Listen+`","modules":{"cluster":`+string(cluster)+`}}`), "")
	}
	one := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.1:8790", Peers: []string{"10.0.0.1:8790", "10.0.0.2:8790"}})
	if two := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.2:8790", Peers: []string{"10.0.0.2:8790", "10.0.0.1:8790"}}); two != one {
		t.Error("two nodes with the same peers differ")
	}
	if other := version(config.ClusterConfig{Enabled: true, Listen: "10.0.0.1:8790", Peers: []string{"10.0.0.3:8790"}}); other == one {
		t.Error("other peers do not show")
	}
}
