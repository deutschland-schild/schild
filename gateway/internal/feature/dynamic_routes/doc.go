// Package dynamic_routes serves websites that are added while the gateway runs, in
// addition to those of the Caddyfile.
//
// # Problem
//
// A portal adds a website for a customer, and nobody wants to edit the Caddyfile and
// reload for it. A route, such as shop.example to http://127.0.0.1:8080, is in force at
// once and still there after a restart. In a group it holds for every gateway.
//
// # API
//
// The module registers its endpoints with the dashboard API, which knows nothing of routes:
//
//	PUT /api/v0/routes/shop
//	  -> dashboard API     checks login, origin and CSRF token, writes the audit log
//	  -> putRoute          reads the JSON, answers with a status
//	  -> Put               checks, loads and stores the route
//
// At a start and a reload the core asks the module for the Caddyfile config of its routes,
// and puts it behind the Caddyfile of the operator. In a group the cluster module hands over
// the routes that other gateways changed.
//
// # Implementation idea
//
// A change is loaded into Caddy first, and stored after that:
//
//	Put, Delete --> load into Caddy --> record of the group, or
//	                                    routes.json alone
//	                                         |
//	                                         v
//	other gateway --> TakeGroupRoute ------> view --> routes.json
//	                                         |
//	                  look, every second <---+---> load into Caddy
//
// The view is what this gateway holds. The look writes files that are behind, and loads again
// what could not be loaded.
//
// # Implementation details
//
//   - A change that could not be stored takes back what it loaded, so after an error the
//     routes are those of before.
//   - A host belongs to one route. If two gateways of a group take routes with the same host
//     at the same moment, both decide the same way which one is loaded.
//   - A gateway that joins a group hands over the routes it held before. TEMPORARY here,
//     until the cluster module does it (RFC-0153).
//   - dynamic_routes_state.go begins with all it guarantees, and with the order of its locks.
package dynamic_routes
