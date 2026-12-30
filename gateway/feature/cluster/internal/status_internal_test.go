package internal

import (
	"encoding/json"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/cluster/config"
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

// A gateway of an earlier release says nothing about its sites. That is no difference.
func TestSameConfig(t *testing.T) {
	own := nodeVersions{Config: "a", Sites: "x"}
	for told, want := range map[[2]string]bool{{"a", "x"}: true, {"a", "y"}: false, {"b", "x"}: false, {"a", ""}: true, {"b", ""}: false} {
		if got := (nodeVersions{Config: told[0], Sites: told[1]}).sameConfig(own); got != want {
			t.Errorf("%v against %v: %v", told, own, got)
		}
	}
}
