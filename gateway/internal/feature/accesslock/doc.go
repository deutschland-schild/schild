// Package accesslock closes a website, or a part of it, to visitors who may not see it:
//
//   - access lock: visitors need the shared password, or an address that is allowed
//     (e.g. for /wp-admin/, or a website that is not public yet)
//   - maintenance mode: the whole website is closed, except to the own addresses of the
//     allowlist
//
// A website can have both. A visitor who may not pass sees a page of schild:
// maintenance, login or "Kein Zugriff".
//
// Too many wrong passwords from one network lock it out of the login for a while.
package accesslock
