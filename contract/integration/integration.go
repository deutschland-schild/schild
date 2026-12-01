// Package integration is the contract of the integration API of the gateway
// (MVP-35, D107, contracts/api/integration.openapi.yaml): the backend of a
// hoster's or an agency's portal opens a short session for one website and
// reads that website's traffic and events with it, and sets its rule
// exceptions. The portal signs its customers in; schild has no customer
// login. This package holds the capabilities, the format of a portal key
// and of a session token, the limits and the OpenAPI document the gateway
// serves.
package integration

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Prefix of every route of the API.
const Prefix = "/integration/v0"

// Capabilities a portal key may allow and a session may ask for. Each is
// named; none is implied by another.
const (
	// CapTrafficRead: the report, the lists and the last 30 minutes.
	CapTrafficRead = "traffic:read"
	// CapEventsRead: request and block events of the website.
	CapEventsRead = "events:read"
	// CapExceptionsWrite: set and remove rule exceptions of the website;
	// includes reading them.
	CapExceptionsWrite = "exceptions:write"
	// CapAddressesFull: a session may ask for full client addresses. Without
	// it a client is a network (/24, /48) and a pseudonym.
	CapAddressesFull = "addresses:full"
	// CapAllowlistWrite: list, add and remove own IPs of the website (no_block
	// only, never bypass_waf).
	CapAllowlistWrite = "allowlist:write"
	// CapBlocksRelease: list blocks of the website and release automatic blocks
	// triggered by an incident of this website.
	CapBlocksRelease = "blocks:release"
	// CapBlocksWrite: list, set and remove manual IP/CIDR blocks scoped to this
	// website only.
	CapBlocksWrite = "blocks:write"
	// CapAccessWrite: read and change the access protection and maintenance
	// mode of the website (never returns passwords).
	CapAccessWrite = "access:write"
)

// Capabilities lists what this build serves, in the order of help texts and
// the API enum.
var Capabilities = []string{
	CapTrafficRead,
	CapEventsRead,
	CapExceptionsWrite,
	CapAddressesFull,
	CapAllowlistWrite,
	CapBlocksRelease,
	CapBlocksWrite,
	CapAccessWrite,
}

// CapabilityHelp says in a few words what each capability allows.
var CapabilityHelp = map[string]string{
	CapTrafficRead:     "numbers of the website: report, lists, the last 30 minutes",
	CapEventsRead:      "request and block events of the website",
	CapExceptionsWrite: "set and remove rule exceptions of the website, and read them",
	CapAddressesFull:   "a session may ask for full client addresses instead of network and pseudonym",
	CapAllowlistWrite:  "list, add and remove own IPs of the website (no_block only)",
	CapBlocksRelease:   "list blocks of the website and release automatic blocks of its incidents",
	CapBlocksWrite:     "list, set and remove manual IP/CIDR blocks scoped to the website",
	CapAccessWrite:     "read and change the access protection and maintenance mode of the website",
}

// Planned are capabilities of MVP-35 this build does not serve yet.
var Planned = []string{}

// ValidCapability reports whether this build serves c.
func ValidCapability(c string) bool { return slices.Contains(Capabilities, c) }

// CapabilityList is Capabilities for help and error texts.
func CapabilityList() string { return strings.Join(Capabilities, ", ") }

// CheckCapabilities checks a list a key or a session names: 1 to all of
// Capabilities, each once. It returns the list sorted.
func CheckCapabilities(caps []string) ([]string, error) {
	if len(caps) == 0 {
		return nil, errors.New("no capability named: name each one, none is given without")
	}
	out := slices.Clone(caps)
	sort.Strings(out)
	for i, c := range out {
		if slices.Contains(Planned, c) {
			return nil, fmt.Errorf("capability %q is not served by this version", c)
		}
		if !ValidCapability(c) {
			return nil, fmt.Errorf("capability %q: want one of %s", c, CapabilityList())
		}
		if i > 0 && out[i-1] == c {
			return nil, fmt.Errorf("capability %q named twice", c)
		}
	}
	return out, nil
}

// Limits (also in the OpenAPI document).
const (
	// Session lifetime in seconds.
	DefaultTTL = 900
	MinTTL     = 60
	MaxTTL     = 3600
	// MaxKeyTTL of a portal key; an expiry is required.
	MaxKeyTTL = 365 * 24 * time.Hour
	// MaxKeys a gateway keeps, revoked and expired ones included until
	// they are removed with `schild portal prune`.
	MaxKeys = 64
	// MaxKeyWebsites a key names (a key for every website names none).
	MaxKeyWebsites = 500
	// MaxExceptionsPerWebsite set through this API.
	MaxExceptionsPerWebsite = 50
	// MaxAllowlistPerWebsite own IPs set through this API for one website.
	MaxAllowlistPerWebsite = 50
	// MaxBlocksPerWebsite manual blocks set through this API for one website.
	MaxBlocksPerWebsite = 50
	// MinBlockDuration and MaxBlockDuration in seconds (1 min to 30 days).
	MinBlockDuration = 60
	MaxBlockDuration = 30 * 24 * 3600
	// MaxAllowlistLabel is the longest label of an allowlist entry.
	MaxAllowlistLabel = 100
	// MaxBody of a request.
	MaxBody = 4096
	// MaxBytes of an answer.
	MaxBytes = 1 << 20
	// MaxRows of a page.
	MaxRows = 200
	// EventWindow is the longest to - from of listEvents.
	EventWindow = 24 * time.Hour
	// ReportCache is how long a report is answered from memory, per
	// website and query.
	ReportCache = 30 * time.Second
	// MaxActor is the longest actor of a session.
	MaxActor = 64
)

// Address forms of a session.
const (
	AddressesNetwork = "network"
	AddressesFull    = "full"
)

// Problem codes of this API besides invalid, unauthenticated, forbidden,
// not_found, rate_limited and internal.
const (
	// CodeCapability: the session or the key lacks the capability, or the
	// session asked for a website or capability above what the key allows.
	CodeCapability = "capability_required"
	// CodeNotOwn: the exception was not set through this API.
	CodeNotOwn = "not_own"
	// CodeWriteBudget: too many changes in an hour.
	CodeWriteBudget = "write_budget"
	// CodeExceptionCap: the website holds MaxExceptionsPerWebsite.
	CodeExceptionCap = "exception_cap"
	// CodeAllowlistCap: the website holds MaxAllowlistPerWebsite.
	CodeAllowlistCap = "allowlist_cap"
	// CodeBlockCap: the website holds MaxBlocksPerWebsite.
	CodeBlockCap = "block_cap"
)

var actorRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidActor reports whether s is the opaque id a portal gives the person
// it acts for. The guide says not to use names or mail addresses.
func ValidActor(s string) bool { return actorRe.MatchString(s) }

// ------------------------------------------------------------ portal key

// A portal key is "spk1_" + 43 characters of unpadded base64url (32 random
// bytes). Only its SHA-256 is stored; it is shown once by the CLI.
const KeyPrefix = "spk1_"

var (
	keyRe   = regexp.MustCompile(`^spk1_[A-Za-z0-9_-]{43}$`)
	keyIDRe = regexp.MustCompile(`^pk_[0-9a-f]{12}$`)
)

// NewKey returns a fresh portal key.
func NewKey() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return KeyPrefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// ValidKey reports whether s has the format of a portal key.
func ValidKey(s string) bool { return keyRe.MatchString(s) }

// HashKey is the stored form of a portal key (hex SHA-256).
func HashKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

// KeyID is the public id of a portal key ("pk_" + 12 hex of its hash), the
// id of the actor in the audit log.
func KeyID(key string) string { return "pk_" + HashKey(key)[:12] }

// ValidKeyID reports whether s has the format of a key id.
func ValidKeyID(s string) bool { return keyIDRe.MatchString(s) }

// ParseKeyTTL parses the CLI expiry "<n>d" (1 to 365 days).
func ParseKeyTTL(s string) (time.Duration, error) {
	n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
	if !strings.HasSuffix(s, "d") || err != nil || n < 1 || time.Duration(n)*24*time.Hour > MaxKeyTTL {
		return 0, fmt.Errorf("expiry %q: want 1d to 365d", s)
	}
	return time.Duration(n) * 24 * time.Hour, nil
}

// --------------------------------------------------------- session token

// A session token is "sst1_" + base64url(claims) + "." + base64url(MAC).
// The MAC is HMAC-SHA256 over the encoded claims with the signing key of
// the portal key, which every node of a group holds: a session opened on
// one node is valid on every node, and it ends with its key. The format is
// the gateway's own; a portal treats the token as opaque.
const SessionPrefix = "sst1_"

// MaxSessionToken bounds a token before it is parsed.
const MaxSessionToken = 1024

// Claims of a session token.
type Claims struct {
	// Key is the id of the portal key that opened the session.
	Key string `json:"k"`
	// ID is the session id: 16 hex characters. Its first eight name the
	// session in the audit log.
	ID string `json:"s"`
	// Website the session is bound to.
	Website string `json:"w"`
	// Capabilities of the session, sorted.
	Capabilities []string `json:"c"`
	// Actor is the portal's opaque id of the person it acts for.
	Actor string `json:"a"`
	// Addresses is AddressesNetwork or AddressesFull.
	Addresses string `json:"d"`
	// Issued and Expires in Unix seconds.
	Issued  int64 `json:"i"`
	Expires int64 `json:"e"`
}

var sessionIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// NewSessionID returns a fresh session id.
func NewSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// NewSignKey returns the signing key of a new portal key.
func NewSignKey() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func mac(signKey []byte, body string) []byte {
	m := hmac.New(sha256.New, signKey)
	m.Write([]byte("schild-integration-session-v1\x00"))
	m.Write([]byte(body))
	return m.Sum(nil)
}

// SignSession returns the token of c.
func SignSession(signKey []byte, c Claims) (string, error) {
	if len(signKey) < 32 {
		return "", errors.New("integration: signing key too short")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	return SessionPrefix + body + "." + base64.RawURLEncoding.EncodeToString(mac(signKey, body)), nil
}

// ErrSession: the token is no session token of this gateway.
var ErrSession = errors.New("integration: not a session token")

// PeekSession reads the claims of a token without checking its MAC, to find
// the key that signed it. Nothing of the result may be trusted before
// VerifySession.
func PeekSession(token string) (Claims, error) {
	var c Claims
	rest, ok := strings.CutPrefix(token, SessionPrefix)
	if !ok || len(token) > MaxSessionToken {
		return c, ErrSession
	}
	body, _, ok := strings.Cut(rest, ".")
	if !ok {
		return c, ErrSession
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return c, ErrSession
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, ErrSession
	}
	if !ValidKeyID(c.Key) || !sessionIDRe.MatchString(c.ID) || c.Website == "" || len(c.Website) > 253 || !ValidActor(c.Actor) ||
		(c.Addresses != AddressesNetwork && c.Addresses != AddressesFull) || c.Expires <= c.Issued || c.Expires-c.Issued > MaxTTL {
		return c, ErrSession
	}
	if caps, err := CheckCapabilities(c.Capabilities); err != nil || !slices.Equal(caps, c.Capabilities) {
		return c, ErrSession
	}
	return c, nil
}

// VerifySession checks the MAC of a token with the signing key of its
// portal key and returns its claims. It does not check the time, the state
// of the key or what the key allows now: the caller does, on every call.
func VerifySession(signKey []byte, token string) (Claims, error) {
	c, err := PeekSession(token)
	if err != nil {
		return c, err
	}
	rest := strings.TrimPrefix(token, SessionPrefix)
	body, sig, _ := strings.Cut(rest, ".")
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(signKey) < 32 || !hmac.Equal(got, mac(signKey, body)) {
		return Claims{}, ErrSession
	}
	// One spelling per token: a token whose claims decode the same but
	// read differently is refused.
	raw, _ := json.Marshal(c)
	if base64.RawURLEncoding.EncodeToString(raw) != body {
		return Claims{}, ErrSession
	}
	return c, nil
}

// ShortSession is the id of a session in the audit log: eight hex
// characters, never the token.
func ShortSession(id string) string {
	if len(id) < 8 {
		return ""
	}
	return id[:8]
}
