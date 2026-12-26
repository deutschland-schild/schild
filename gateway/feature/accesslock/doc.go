// Package accesslock closes a website, or a part of it, to visitors who may not see it.
//
// # Problem
//
// A website is not public yet, or its admin area should not be open to everyone, and the
// website itself has no login for that. There are two ways to close it, and a website can
// have both:
//
//   - access lock: visitors need the shared password, or an address that is allowed
//     (e.g. for /wp-admin/, or for the whole website)
//   - maintenance mode: the whole website is closed, except to the own addresses of the
//     allowlist
//
// A visitor who may not pass sees a page of schild: maintenance, login or "Kein Zugriff".
//
// # API
//
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The dashboard API has endpoints that show and change both:
//
//	PUT /api/v0/websites/{website}/access
//	  -> dashboard API      checks login, origin and CSRF token
//	  -> DashboardEndpoints reads the JSON, answers with a status
//	  -> SetAccess          checks the lock, stores it and puts it in force
//
// A portal does the same for its website through the integration API (IntegrationEndpoints),
// and the operator on the host with `schild lock`. The hot path asks about each request
// (CalledFromHotPath).
//
// # Implementation idea
//
// A request to a closed website is decided before anything else looks at it (AnswerLockedWebsite):
//
//	request --> maintenance mode --> login form --> access lock --> other checks, website
//	                  |                  |               |
//	                  v                  v               v
//	             maintenance       cookie of the    login, maintenance or
//	                page              session       "Kein Zugriff" page
//
// Who passes is decided by contract/access, the same way everywhere. A change is in
// schild.db before it is in force, and the group shares it.
//
// # Implementation details
//
//   - Wrong passwords: 5 from one address prefix (/24, /48) in 15 min lock it out of the
//     login for 15 min. They are counted across a reload, or each one would give new attempts.
//   - Only two passwords are hashed at once, because a hash takes much memory. Others wait up
//     to 2 s.
//   - The session is a signed cookie. Every change of a lock ends the sessions of the website.
//   - A reload must not open what is closed. The module compares everything that decides a
//     request for a name of a locked website in the running and the next config
//     (internal/served_routes), and refuses the next one when anything differs. It reads the locks
//     from schild.db, and no lock changes while a reload runs (PauseChanges). A config with
//     sites schild does not know is refused while a website is locked.
//   - `schild front` reads the closed websites from a file, for the time schild does not run.
package accesslock
