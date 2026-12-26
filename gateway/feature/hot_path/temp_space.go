package hot_path

import "github.com/deutschland-schild/schild/gateway/core/modules"

// UsesTempSpace says how much of the disk under the data directory the bodies of requests may
// take while they are read. Find it with NoTempSpace for a build without the module.
type UsesTempSpace interface {
	TempSpaceBytes() int64
}

// NoTempSpace takes none.
var NoTempSpace UsesTempSpace = noTempSpace{}

type noTempSpace struct{}

func (noTempSpace) TempSpaceBytes() int64 { return 0 }

// PlansTempSpace is the factory of the module for the disk budget, which counts before
// anything is built. Fill it from the config, then call SetDefaults and Check as Caddy does.
type PlansTempSpace interface {
	modules.SchildServiceFactory
	UsesTempSpace
	SetDefaults()
	Check() error
}

var _ UsesTempSpace = noTempSpace{}
