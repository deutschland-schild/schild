// Package impl keeps the routes, and puts them behind the Caddyfile that runs:
//
//	dashboard API --> PutRoute, DeleteRoute --> load into Caddy --> record of the group, or
//	                                                                routes.json alone
//	                                                                     |
//	                                                                     v
//	other gateway --> TakeGroupRoute ----------------------------------> view --> routes.json
//	                                                                     |
//	                                              look, every second <---+---> load into Caddy
//
// A call that could not be stored takes back what it loaded, so an error means that nothing
// changed.
//
//   - DynamicRoutesState: the view, which is what this gateway holds. The file begins with
//     what it guarantees, and with the order of its locks
//   - DynamicRoutesService: the look. It writes files that are behind, and loads again what
//     could not be loaded
//   - group_routes.go: what it knows of the group, such as handing over the routes it held
//     before it had one. TEMPORARY, until the cluster module has it (RFC-0153)
//   - routes_files.go: routes.json, and the list of the routes to hand over
//
// A start and a reload take the routes from routes.json (CaddyfileOfStoredRoutes).
package impl
