package reqring

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	cr "github.com/deutschland-schild/schild/contract/requests"
)

// DimensionFilter is one `dimension:value` of the click-to-filter (FEAT-04).
type DimensionFilter struct{ Dim, Value string }

// BotDirectory is what the bot overview needs from the bot engine
// (catalogue, range snapshots, switches, robots.txt fetches).
type BotDirectory interface {
	BotNames
	Bot(id uint16) *bots.Bot
	CatalogueVersion() string
	Ranges() []cr.RangeInfo
	Settings() cr.VerificationSettings
	// RobotsFetched reports whether the robots.txt of a website is known.
	RobotsFetched(site string) bool
}

// FormatUUIDBytes is the canonical form of 16 bytes.
func FormatUUIDBytes(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

// ErrBusy: another query held the lock longer than maxQueryWait (one at a time
// per gateway; 429).
var ErrBusy = errors.New("reqring: another request query is running")

// ErrInvalid is a bad parameter (400 invalid with the parameter's pointer).
type ErrInvalid struct{ Param, Msg string }

func (e *ErrInvalid) Error() string { return e.Param + ": " + e.Msg }

// BotNames maps catalogue bot ids to their compact numbers and back.
type BotNames interface {
	BotID(name string) (uint16, bool)
	BotName(id uint16) string
}

// Filter selects records (queryRequests parameters; zero values match all).
type Filter struct {
	Site        string
	Path        string
	Rule        string
	Outcome     int // -1 any
	StatusClass int // -1 any, else 1..5
	Country     string
	BotCategory int // -1 any
	Bot         int // -1 any, else the compact id
	Verif       int // -1 any, else 1..4
	Visitor     *[8]byte
	IP          netip.Addr // invalid: any
	UserAgent   string     // lower case; part of the value (FEAT-11)
}

// AnyFilter matches every record.
func AnyFilter() Filter {
	return Filter{Outcome: -1, StatusClass: -1, BotCategory: -1, Bot: -1, Verif: -1}
}

// ParseVisitor parses a v1- visitor key.
func ParseVisitor(s string) (*[8]byte, bool) {
	if !cr.ValidVisitorKey(s) {
		return nil, false
	}
	var v [8]byte
	if _, err := hex.Decode(v[:], []byte(s[3:])); err != nil {
		return nil, false
	}
	return &v, true
}

// wireTime is the form of a time in the API.
const wireTime = "2006-01-02T15:04:05.000Z"

// FormatMs renders a ms time as a Timestamp with milliseconds.
func FormatMs(ms int64) string { return time.UnixMilli(ms).UTC().Format(wireTime) }

// QueryParams of queryRequests.
type QueryParams struct {
	From, To time.Time
	Filter   Filter
	Cursor   string
	Limit    int
	// MaxWindow and MaxScan: 6 h and 100000 for the dashboard, 1 h and
	// 10000 for the agent API.
	MaxWindow time.Duration
	MaxScan   int
}
