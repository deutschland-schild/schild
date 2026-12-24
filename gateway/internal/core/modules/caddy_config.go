package modules

// ChangesCaddyConfig is a SchildServiceFactory that sets its own part of the config of
// Caddy, such as the storage of the certificates.
//
// A config is made in the process of the command (`schild run`, `schild reload`) and once
// more in the gateway, which refuses it when the two differ. So the change depends on the
// config and the settings of the module only, and is the same every time.
//
// It sees the config that Caddy's adapter made of the Caddyfile, or the one site without a
// Caddyfile. The admin API and the app schild are not in it: the core sets them last. The
// hook is not called for a config whose sites the operator wrote in the JSON of Caddy.
type ChangesCaddyConfig interface {
	// ChangeCaddyConfig changes next. An error refuses the config.
	ChangeCaddyConfig(next map[string]any) error
}

// ChecksCaddyConfig is a SchildServiceFactory that refuses a config of Caddy. Every module
// has made its changes before the first one checks (ChangesCaddyConfig), so a check sees
// the config as it will run, whatever the order of the modules.
type ChecksCaddyConfig interface {
	// CheckCaddyConfig looks at next and changes nothing. running is the config that next
	// takes the place of. It is nil where next is checked on its own: at a start, and in
	// the process of a command. A reload does both, so a module is asked more than once
	// for the same config. An error refuses the config, warnings are for the operator.
	CheckCaddyConfig(next, running []byte) (warnings []string, err error)
}
