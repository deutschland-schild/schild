package retention

// SharedOverlayKey is for the tests of package retention_test. Those use the outbox of the audit
// log, which reads the config with core/caddy_config, and that imports this package.
const SharedOverlayKey = sharedOverlayKey
