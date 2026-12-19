// Package integrationapi is the integration API of `schild run` (MVP-35,
// D107, contracts/api/integration.openapi.yaml): the backend of a hoster's or
// an agency's portal opens a short session for one website with its portal key
// and reads that website's traffic and events with it, and sets its rule
// exceptions. Customers never sign in to schild.
//
// The API has a listener of its own. A session is bound to one website: no
// handler takes a website from the request, it comes from the verified token,
// and an id of another website answers as an id nobody knows.
package integrationapi
