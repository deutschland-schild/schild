package internal

import (
	"encoding/json"
	"maps"
	"slices"

	group "github.com/deutschland-schild/schild/gateway/feature/cluster"
)

// The gateways of a group should run the same modules. While an update is under way they do
// not, and that is fine. Two gateways of the same version with different modules were built
// differently, and only a person can put that right: the dashboard names the gateway and what
// it lacks. Nothing is decided by it.

const (
	// maxConfigWord bounds the word tellConfig. A gateway drops a longer one.
	maxConfigWord = 2048
	// maxToldModules and maxModuleName bound the modules another gateway names.
	maxToldModules = 128
	maxModuleName  = 64
)

// modulesOfBuild are the names of the modules of this build, without "schild.". A config runs
// all of them, also those it does not name.
func (s *ClusterState) modulesOfBuild() []string {
	var settings struct {
		Modules map[string]json.RawMessage `json:"modules"`
	}
	_ = json.Unmarshal(s.core.SettingsJSON(), &settings) // the core made it
	return slices.Sorted(maps.Keys(settings.Modules))
}

// configWord is the word a gateway tells the others. The modules are left out when it would
// get too long: without them the others know less, without the word they know nothing.
func configWord(v nodeVersions) ([]byte, error) {
	body, err := json.Marshal(v)
	if err == nil && len(body) > maxConfigWord {
		v.Modules = nil
		body, err = json.Marshal(v)
	}
	return body, err
}

// cleanModules bounds the modules another gateway named. nil: it named none, as a gateway of an
// earlier release does, or something that is no list of modules.
func cleanModules(told []string) []string {
	if len(told) > maxToldModules {
		return nil
	}
	for _, name := range told {
		if len(name) == 0 || len(name) > maxModuleName {
			return nil
		}
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
				return nil
			}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(told)))
}

// fillMissingModules names for each gateway the modules it lacks and another gateway of the
// same version has. modules are those of each gateway by its id. One that named none is left
// out.
func fillMissingModules(members []group.GroupMember, modules map[string][]string) {
	ofVersion := map[string]map[string]bool{}
	for _, m := range members {
		if ofVersion[m.Version] == nil {
			ofVersion[m.Version] = map[string]bool{}
		}
		for _, name := range modules[m.ID] {
			ofVersion[m.Version][name] = true
		}
	}
	for i, m := range members {
		has := modules[m.ID]
		if m.Version == "" || len(has) == 0 {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(ofVersion[m.Version])) {
			if !slices.Contains(has, name) {
				members[i].ModulesMissing = append(members[i].ModulesMissing, name)
			}
		}
	}
}
