package cluster

// SharesForAbsentModules is a module that knows what others share when a build lacks them. A
// gateway without such a module shares it all the same: it hands on what the rest of the
// group has, and holds the same state once it runs with the module again.
type SharesForAbsentModules interface {
	// ValuesOfAbsentModules and TablesOfAbsentModules name everything that a build can lack.
	// The group leaves out what a module of the build shares itself.
	ValuesOfAbsentModules() []SharedValue
	TablesOfAbsentModules() []SharedTable
}
