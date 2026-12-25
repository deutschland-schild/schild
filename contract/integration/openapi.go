package integration

import _ "embed"

// OpenAPI is contracts/api/integration.openapi.yaml as one JSON document,
// served at GET /integration/v0/openapi.json. `mise run //contract:sync` writes
// it; TestIntegrationBundle in contract/apispec fails when it is stale.
//
//go:embed openapi.json
var OpenAPI []byte
