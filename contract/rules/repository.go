package rules

import "fmt"

// Repository names one of the three sources of rules. Nobody can make another one than
// those below: text from outside goes through ParseRepository, also in JSON. The zero value
// is no repository.
type Repository struct{ name string }

// The names are the same in the settings, both APIs, events and the dashboard.
var (
	RepoCRS      = Repository{"crs"}      // OWASP CRS, built into the binary
	RepoCrowdsec = Repository{"crowdsec"} // CrowdSec Hub virtual patches: image snapshot plus updates
	RepoLocal    = Repository{"local"}    // the operator's files in rules.d
)

// Repositories returns every repository in the order of the lists.
func Repositories() []Repository { return []Repository{RepoCRS, RepoCrowdsec, RepoLocal} }

func ParseRepository(name string) (Repository, error) {
	for _, r := range Repositories() {
		if r.name == name {
			return r, nil
		}
	}
	return Repository{}, fmt.Errorf("%q is no rule repository: crs, crowdsec or local", name)
}

func (r Repository) String() string { return r.name }

// IsZero reports whether this is no repository. JSON leaves such a field out with omitzero.
func (r Repository) IsZero() bool { return r == Repository{} }

func (r Repository) MarshalText() ([]byte, error) { return []byte(r.name), nil }

func (r *Repository) UnmarshalText(text []byte) (err error) {
	*r, err = ParseRepository(string(text))
	return err
}
