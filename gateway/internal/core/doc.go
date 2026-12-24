// Package core is the gateway behind the Caddy app schild. NewGateway builds one from
// schild.yaml, Start and Stop run it, and a reload puts a new config into the one that runs:
//
//	caddyplugin   the Caddy app and the directive schild
//	     |
//	  Gateway     schild.yaml, listeners, reloads, background loops
//	     |
//	  modules     one service of each feature in the build (package modules). One of them
//	              takes the requests, and asks others about each
//
// To read it, begin with gateway.go (what a gateway is made of), init.go (in which order),
// run.go (start and stop), reload.go and modules.go.
//
// The core imports no feature. It asks the modules only what any module could answer, and
// does not know who does.
package core
