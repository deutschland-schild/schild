// Package core is the gateway behind the Caddy app schild. NewGateway builds one from
// schild.yaml, Start and Stop run it, and a reload puts a new config into the one that runs:
//
//	caddyplugin   the Caddy app and the directive schild
//	     |
//	  Gateway     store, audit log, websites, limits, background loops
//	     |  \
//	     |   modules    one service of each feature in the build (package modules)
//	     |
//	    Gate      asks them about each request
//
// To read it, begin with gateway.go (what a gateway is made of), init.go (in which order),
// run.go (start and stop), reload.go and modules.go. The files modules_*.go and those
// named after a feature are what the core still does for it.
//
// The parts of a gateway lie in the packages below. The core knows a feature by its
// contract only, so a build can leave each of them out.
package core
