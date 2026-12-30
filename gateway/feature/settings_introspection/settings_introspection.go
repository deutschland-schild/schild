package settings_introspection

// ProvidesSettingsIntrospection is for display only. Only a module needs it whose settings
// people can change in the dashboard.
type ProvidesSettingsIntrospection interface {
	SettingsIntrospection() SettingsIntrospection
}

// SettingsIntrospection are the settings of a module that people can change in the dashboard.
type SettingsIntrospection struct {
	Settings []IntrospectedSetting
}

// IntrospectedSetting is one setting as it applies now.
type IntrospectedSetting struct {
	// Path has the names of the Caddyfile with dots between them: storage.keep_events, or
	// behaviour.scenario.path_probing.count.
	Path string
	// Value is written as in the Caddyfile: 30d. "" stands for none.
	Value string
	// Changed: somebody changed it in the dashboard or over an API, and the change applies.
	Changed bool
}
