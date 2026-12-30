package decisions

import (
	"crypto/rand"
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
)

// Incident is the number of an incident, such as K7QM-4XWD. The visitor reads it on the block
// page, and the operator finds the decision with it.
//
// JSON and the database read every text: in a group the number is the ID of a record, and
// another version may write it in another form (contracts/cluster.md). What a person or an API
// client enters goes through ParseIncident. The zero value is no incident.
type Incident struct{ number string }

// incidentAlphabet avoids look-alike characters (no 0/O, 1/I).
const incidentAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

var incidentForm = regexp.MustCompile(`^[` + incidentAlphabet + `]{4}-[` + incidentAlphabet + `]{4}$`)

// NewIncident draws a number.
func NewIncident() Incident {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	out := make([]byte, 0, 9)
	for i, c := range b {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, incidentAlphabet[int(c)%len(incidentAlphabet)])
	}
	return Incident{string(out)}
}

// IncidentOfHash is the number of something that every gateway of a group finds by itself: the
// same hash is the same number.
func IncidentOfHash(hash uint64) Incident {
	out := make([]byte, 0, 9)
	for i := range 8 {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, incidentAlphabet[(hash>>(8*i))&0xff%uint64(len(incidentAlphabet))])
	}
	return Incident{string(out)}
}

// ParseIncident is for a number that somebody entered.
func ParseIncident(text string) (Incident, error) {
	if i := (Incident{text}); i.WellFormed() {
		return i, nil
	}
	return Incident{}, fmt.Errorf("%q is no incident number: it is written like K7QM-4XWD", text)
}

// IncidentOfRecord is the number a record of the group has as its ID.
func IncidentOfRecord(id string) Incident { return Incident{id} }

func (i Incident) String() string { return i.number }

// Compare orders incidents by their number.
func (i Incident) Compare(other Incident) int { return strings.Compare(i.number, other.number) }

// IsZero reports whether there is no incident. JSON leaves such a field out with omitzero.
func (i Incident) IsZero() bool { return i == Incident{} }

// WellFormed reports whether the number has the form this version draws. The APIs show no other.
func (i Incident) WellFormed() bool { return incidentForm.MatchString(i.number) }

func (i Incident) MarshalText() ([]byte, error) { return []byte(i.number), nil }

func (i *Incident) UnmarshalText(text []byte) error {
	i.number = string(text)
	return nil
}

func (i Incident) Value() (driver.Value, error) { return i.number, nil }

func (i *Incident) Scan(column any) error {
	text, ok := column.(string)
	if !ok {
		return fmt.Errorf("an incident number is text, not %T", column)
	}
	i.number = text
	return nil
}
