// Package impl looks addresses up in database files on this server:
//
//		provider --> databaseUpdater --> files --> GeoDatabase --> country, network, class
//		(IPinfo, MaxMind)                  ^            ^
//		                          container image    address of a request
//
//	  - databaseUpdater: only with a provider that downloads. It checks a file before it
//	    replaces the old one. When that fails, the old one stays in use
//	  - files: until the first download those of the container image are used. Without any
//	    file every address is unknown (ZZ)
//	  - GeoDatabase: opens changed files while requests go on. When the database knows no
//	    class of the network, its name gives one (guessNetClass)
package impl
