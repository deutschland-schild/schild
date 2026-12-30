package internal

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/cluster"
)

const (
	askSettings = "settings-introspection"
	// askTimeout is how long the page waits for a gateway.
	askTimeout = 2 * time.Second
	// Bounds of an answer.
	maxAnswer   = 512 << 10
	maxSettings = 5000
)

// settingsOfGateway is the answer to the question askSettings.
type settingsOfGateway struct {
	// SitesKnown: the settings have the sites and the options of Caddy. False in a Caddy of the
	// operator's own, and when they did not fit into the answer.
	SitesKnown bool      `json:"sites_known"`
	Settings   []setting `json:"settings"`
}

// keptFor is how long an answer is used again. A switch with a hint would ask each time else.
const keptFor = time.Minute

// OtherGateways are the members of the group, once this gateway takes part in it, and what they
// answered lately. The group says who they are only once and outlives a reload, so this does too.
type OtherGateways struct {
	now atomic.Pointer[cluster.OtherGateways]

	mu      sync.Mutex
	answers map[string]keptAnswer // by the id of the gateway
}

type keptAnswer struct {
	at       time.Time
	settings settingsOfGateway
}

func NewOtherGateways() *OtherGateways { return &OtherGateways{answers: map[string]keptAnswer{}} }

// Destruct ends the state with the last config.
func (*OtherGateways) Destruct() error { return nil }

func (o *OtherGateways) kept(id string) (settingsOfGateway, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	answer, ok := o.answers[id]
	return answer.settings, ok && time.Since(answer.at) < keptFor
}

// keep also drops what is too old, so that a gateway that left does not stay.
func (o *OtherGateways) keep(id string, settings settingsOfGateway) {
	o.mu.Lock()
	defer o.mu.Unlock()
	maps.DeleteFunc(o.answers, func(_ string, a keptAnswer) bool { return time.Since(a.at) >= keptFor })
	o.answers[id] = keptAnswer{at: time.Now(), settings: settings}
}

// GroupExchanges answers the others with the settings of this gateway, and learns whom to ask.
func (s *SettingsIntrospectionService) GroupExchanges() []cluster.GroupExchange {
	return []cluster.GroupExchange{{
		Name:  "cluster-settings",
		Begin: func(_ context.Context, others cluster.OtherGateways) { s.others.now.Store(&others) },
		Answers: map[string]func(context.Context, string, []byte) ([]byte, error){
			askSettings: func(context.Context, string, []byte) ([]byte, error) {
				here, err := s.settingsHere()
				if err != nil {
					return nil, err
				}
				return answerWith(here)
			},
		},
	}}
}

// answerWith leaves the sites out when the answer gets too long with them.
func answerWith(here settingsOfGateway) ([]byte, error) {
	answer, err := json.Marshal(here)
	if err != nil || len(answer) <= maxAnswer && len(here.Settings) <= maxSettings {
		return answer, err
	}
	here.SitesKnown = false
	here.Settings = slices.DeleteFunc(slices.Clone(here.Settings), func(one setting) bool { return one.Area.ofSites() })
	return json.Marshal(here)
}

// gatewayState says whether a gateway told its settings.
type gatewayState string

const (
	stateKnown gatewayState = "known"
	// stateUnknown: it did not answer in time, runs an earlier release, or its answer is not valid.
	stateUnknown gatewayState = "unknown"
)

// gateway is one gateway with its settings. They are empty unless State is stateKnown.
type gateway struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Self  bool         `json:"self"`
	State gatewayState `json:"state"`

	settingsOfGateway `json:"-"`
}

// allGateways are this gateway and then the others by name. It asks them all at the same time.
func (s *SettingsIntrospectionService) allGateways(ctx context.Context) ([]gateway, error) {
	settings, err := s.settingsHere()
	if err != nil {
		return nil, err
	}
	here := gateway{ID: "local", Name: s.core.NodeName, Self: true, State: stateKnown, settingsOfGateway: settings}
	begun := s.others.now.Load()
	if s.cluster.Group() == nil || begun == nil || (*begun).Removed() {
		return []gateway{here}, nil
	}
	others := *begun
	here.ID, here.Name = others.ID(), others.Name()
	members, err := others.Members()
	if err != nil {
		s.core.Log.Warn("settings: the members of the cluster are not readable", "err", err)
	}
	var asked []gateway
	for _, m := range members {
		if m.Gateway && !m.Self && !m.Removed {
			asked = append(asked, gateway{ID: m.ID, Name: m.Name})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	var answers sync.WaitGroup
	for i := range asked {
		answers.Go(func() { asked[i].ask(ctx, others, s.others) })
	}
	answers.Wait()
	slices.SortFunc(asked, func(a, b gateway) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return append([]gateway{here}, asked...), nil
}

func (g *gateway) ask(ctx context.Context, others cluster.OtherGateways, answers *OtherGateways) {
	if settings, ok := answers.kept(g.ID); ok {
		g.State, g.settingsOfGateway = stateKnown, settings
		return
	}
	g.State = stateUnknown
	raw, err := others.Ask(ctx, g.ID, askSettings, []byte("{}"))
	if err != nil {
		return
	}
	if settings, ok := readAnswer(raw); ok {
		g.State, g.settingsOfGateway = stateKnown, settings
		answers.keep(g.ID, settings)
	}
}

// readAnswer takes the answer of another gateway only when all of it is within the bounds. A
// field it does not know is from a later release and is left out.
func readAnswer(raw []byte) (told settingsOfGateway, ok bool) {
	// The list is read one by one: many empty entries would take far more memory than the answer.
	var answer struct {
		SitesKnown bool            `json:"sites_known"`
		Settings   json.RawMessage `json:"settings"`
	}
	if len(raw) > maxAnswer || json.Unmarshal(raw, &answer) != nil {
		return settingsOfGateway{}, false
	}
	list := json.NewDecoder(bytes.NewReader(answer.Settings))
	if start, err := list.Token(); err != nil || start != json.Delim('[') {
		return settingsOfGateway{}, false
	}
	told.SitesKnown = answer.SitesKnown
	seen := map[settingName]bool{}
	for list.More() {
		var one setting
		if len(told.Settings) == maxSettings || list.Decode(&one) != nil {
			return settingsOfGateway{}, false
		}
		if !one.valid() || seen[one.settingName] {
			return settingsOfGateway{}, false
		}
		seen[one.settingName] = true
		told.Settings = append(told.Settings, one)
	}
	return told, true
}

var validDigest = regexp.MustCompile(`^(?:[0-9a-f]{16})?$`)

func (s setting) valid() bool {
	knownArea := slices.Contains([]area{areaSchild, areaWebsite, areaCaddy, areaRules}, s.Area)
	knownSource := slices.Contains([]source{fromCaddyfile, fromDashboard, fromDefault, sourceUnknown}, s.Source)
	return knownArea && knownSource && s.Path != "" && len(s.Path) <= maxName && len(s.Place) <= maxName &&
		len(s.Value) <= maxValue && validDigest.MatchString(s.HiddenDigest) &&
		printable(s.Place) == s.Place && printable(s.Path) == s.Path && printable(s.Value) == s.Value && (!s.Hidden || s.Value == "")
}
