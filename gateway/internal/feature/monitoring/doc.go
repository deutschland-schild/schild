// Package monitoring shows what happens on a gateway and how its server is doing:
//
//   - requests now and over time (e.g. forwarded, stopped, answered by the app too late)
//   - who asks for what (e.g. path, country, network, browser, bot)
//   - the server (e.g. CPU, memory, disks, network)
//   - hints when something needs attention (e.g. a disk that is full soon)
//   - single requests of the last hours or days (package reqring)
//
// The numbers are sums: no IP address and no key of a client is in them. In a group of
// gateways they are there for each node and for all together.
//
// Others can use:
//
//   - Monitor, NodeView: read the numbers
//   - RequestObserver: get each request that was served
//   - StorageBounds: how much the monitoring may store. The disk budget asks the module,
//     and its factory (PlansStorage) before a gateway runs
//   - SettingsOf: whether it is on, and how long it keeps what
package monitoring
