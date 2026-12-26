package monitoring

import "context"

// OperatingSystem is what somebody who looked at this server itself says of it. Schild
// often runs in a container, where it sees the kernel only and the files of its image.
type OperatingSystem struct {
	Name, Kernel, Arch string
	EOL                *string // the day its support ends, nil when it is not known
	SeenAt             string  // when somebody looked, RFC 3339, "" when it is not known
}

// OperatingSystemSource knows the operating system of this server.
type OperatingSystemSource interface {
	// OperatingSystem is false as long as nobody has looked at the server. It is asked in
	// the background, seldom, and has two seconds for the answer.
	OperatingSystem(ctx context.Context) (OperatingSystem, bool)
}

// ProvidesOperatingSystemSource is a module that knows the operating system of this server.
type ProvidesOperatingSystemSource interface {
	OperatingSystemSource() OperatingSystemSource
}

// UnknownOperatingSystem stands for the module in a build without it. The monitoring then
// shows what the kernel says.
var UnknownOperatingSystem ProvidesOperatingSystemSource = unknownOperatingSystem{}

type unknownOperatingSystem struct{}

func (u unknownOperatingSystem) OperatingSystemSource() OperatingSystemSource { return u }

func (unknownOperatingSystem) OperatingSystem(context.Context) (OperatingSystem, bool) {
	return OperatingSystem{}, false
}

var (
	_ ProvidesOperatingSystemSource = unknownOperatingSystem{}
	_ OperatingSystemSource         = unknownOperatingSystem{}
)
