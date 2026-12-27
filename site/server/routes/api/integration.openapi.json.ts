import spec from '../../../../contract/integration/openapi.json'

// The portal integration API of the gateway (contracts/api/integration.openapi.yaml), bundled into one file by
// `mise run //contract:sync` and prerendered as a static file for /api?spec=integration.
const INTEGRATION_API_SERVER = 'http://127.0.0.1:8790/integration/v0'

export default defineEventHandler(() => {
  const doc = structuredClone(spec) as any
  if (doc.info?.license) delete doc.info.license
  doc.info.title = 'Schild Portal Integration API'
  return {
    ...doc,
    servers: [{ url: INTEGRATION_API_SERVER, description: 'Your gateway, on loopback or private network (listen of the module integration_api)' }],
  }
})
