// Package impl answers the browser on the port of the dashboard, never on that of the
// websites:
//
//		browser --> checkHost --+--> webui (pages)
//		                        |
//		                        +--> requireSession --> operation of the API --> schild.db
//		                        |                          |                      (change and
//		                        +--> login, setup          +--> other modules      audit entry)
//
//	  - checkHost: refuses a host name it does not know, against DNS rebinding
//	    (dashboard.allowed_hosts)
//	  - login, setup: five attempts for each address in 15 minutes. The first password needs
//	    the setup code, also from the server itself
//	  - requireSession: 401 without a session. A change needs the Origin of the dashboard and
//	    the CSRF token of the session as well, or it is refused with 403
//	  - operation: contracts/api/client-dashboard.openapi.yaml, one file for each subject. A
//	    change and its audit entry are one transaction where both lie in schild.db
//
// The answers contain full addresses of visitors.
package impl
