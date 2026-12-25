package integration

// Removal is what became of a portal's request to remove something from its website. A portal
// removes only what was set through this API.
type Removal struct{ name string }

var (
	// NotFound: the website has no such entry. An entry of another website looks the same, so a
	// portal cannot tell the two apart. It is the zero value.
	NotFound = Removal{}
	// NotOwn: someone else set it, so it stays.
	NotOwn  = Removal{"not own"}
	Removed = Removal{"removed"}
)

func (r Removal) String() string {
	if r == NotFound {
		return "not found"
	}
	return r.name
}
