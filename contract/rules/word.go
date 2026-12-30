package rules

import (
	"fmt"
	"strings"
)

// word is the text of a value with a fixed vocabulary. The types that embed it are different
// types, so nobody takes a status for an effect, and their values are made in this package only.
type word struct{ text string }

func (w word) String() string { return w.text }

// IsZero reports whether there is no value. JSON leaves such a field out with omitzero.
func (w word) IsZero() bool { return w.text == "" }

func (w word) MarshalText() ([]byte, error) { return []byte(w.text), nil }

// UnmarshalText keeps a text outside the vocabulary: it equals no value of the package, and one
// such row does not cost the others. What a person or a client sends goes through a Parse function.
func (w *word) UnmarshalText(text []byte) error {
	w.text = string(text)
	return nil
}

// parseWord finds text among the values of a vocabulary. what names it for the error.
func parseWord[T interface {
	comparable
	fmt.Stringer
}](what, text string, vocabulary []T) (T, error) {
	names := make([]string, len(vocabulary))
	for i, v := range vocabulary {
		if names[i] = v.String(); names[i] == text {
			return v, nil
		}
	}
	var none T
	return none, fmt.Errorf("%q is no %s: %s", text, what, strings.Join(names, ", "))
}
