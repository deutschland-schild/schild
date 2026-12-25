package rules

import "fmt"

// State says what a rule repository does. Nobody can make another one than those below:
// text from outside goes through ParseState, also in JSON. The zero value is no state:
// nobody chose one.
type State struct{ name string }

// The three states of a repository.
var (
	StateOff    = State{"off"}    // no rules, nothing fetched
	StateDetect = State{"detect"} // rules match and are logged, never block
	StateBlock  = State{"block"}
)

func ParseState(name string) (State, error) {
	for _, s := range []State{StateOff, StateDetect, StateBlock} {
		if s.name == name {
			return s, nil
		}
	}
	return State{}, fmt.Errorf("%q is no state of a rule repository: off, detect or block", name)
}

func (s State) String() string { return s.name }

// IsZero reports whether nobody chose a state. JSON leaves such a field out with omitzero.
func (s State) IsZero() bool { return s == State{} }

func (s State) MarshalText() ([]byte, error) { return []byte(s.name), nil }

func (s *State) UnmarshalText(text []byte) (err error) {
	*s, err = ParseState(string(text))
	return err
}
