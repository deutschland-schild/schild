// Package impl decides about each request before anything else looks at it:
//
//	request --> maintenance mode --> login form --> access lock --> other checks, website
//	                  |                  |               |
//	                  v                  v               v
//	             maintenance       cookie of the    login, maintenance or
//	                page              session       "Kein Zugriff" page
//
// AccessLockState holds what is in force and the wrong passwords counted. It outlives a
// reload of the config, so that a reload opens no website and gives nobody new attempts.
//
//   - login form: only two passwords are hashed at once, others wait up to 2 s. 5 wrong ones
//     from one address prefix (/24, /48) in 15 min lock it out for 15 min
//   - session: a signed cookie. Every change of a lock ends the sessions of the website
//   - a change is in schild.db before it is in force. The group shares it, and `schild front`
//     reads the closed websites from a file, for the time schild does not run
//
// Who passes is decided by contract/access, the same way everywhere.
package impl
