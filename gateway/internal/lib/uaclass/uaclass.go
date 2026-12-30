// Package uaclass sorts user agents the way the monitoring counts them: the
// class (browser, bot, tool), and of a likely browser its family, system and
// device. The bot catalogue says which bot a user agent names; what calls
// itself a bot and is in no catalogue is no browser either, so the number of
// visitors stays right. The event list filters by the same classes, also on a
// gateway that counts nothing.
//
// All of it runs for each request: nothing allocates.
package uaclass

import (
	"bytes"

	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// Indices into the fixed value lists of the contract (cm.UAClasses, ...).
const (
	ClassBrowser = iota
	ClassBotVerified
	ClassBotUnverified
	ClassTool
	ClassNone
	ClassOther
)

const (
	BrowserChrome = iota
	BrowserEdge
	BrowserFirefox
	BrowserSafari
	BrowserOpera
	BrowserSamsung
	BrowserIE
	BrowserOther
	BrowserNone
)

const (
	OSWindows = iota
	OSMacOS
	OSIOS
	OSAndroid
	OSLinux
	OSChromeOS
	OSOther
	OSNone
)

const (
	DeviceDesktop = iota
	DeviceMobile
	DeviceTablet
	DeviceOther
	DeviceUnknown
)

// Bot categories in the order of cm.BotCategories.
const (
	BotSearch = iota
	BotAITraining
	BotAISearch
	BotAIAssistant
	BotPreview
	BotFeed
	BotMonitoring
	BotSEO
	BotArchive
	BotScanner
	BotTool
	BotLikelyAutomated
	BotLikelyBrowser
)

// Info is the classification of one user agent. Bot is the index into
// cm.BotCategories, ID the entry of the bot catalogue (0: none).
type Info struct {
	Class, Browser, OS, Device, Bot int
	ID                              uint16
}

// MaxBytes of a user agent are looked at.
const MaxBytes = bots.MaxUABytes

// Matcher is the bot catalogue (bots_contract.BotMatcher).
type Matcher interface {
	MatchUA(userAgent string) (id uint16, category int)
}

// NoBots is the Matcher of a build without a catalogue. It names no bot.
type NoBots struct{}

func (NoBots) MatchUA(ua string) (uint16, int) {
	var buf [MaxBytes]byte
	if b := lowerUA(&buf, ua); bytes.HasPrefix(b, []byte("mozilla/")) && !saysBot(b) {
		return 0, BotLikelyBrowser
	}
	return 0, BotLikelyAutomated
}

// Name returns the class of a user agent as the contract writes it (ua_class). Without
// the client address it cannot verify a bot, so a catalogue bot is
// bot_unverified here. b is the bot catalogue, nil without one.
func Name(b Matcher, ua string) string {
	if b == nil {
		b = NoBots{}
	}
	return cm.UAClasses[Classify(b, ua).Class]
}

// Classify classifies a user agent (first 512 bytes, ASCII
// case-insensitive): the bot category and entry come from the catalogue
// (contract/bots Match), browser, OS and device only for likely browsers.
func Classify(b Matcher, ua string) Info {
	if ua == "" {
		return Info{ClassNone, BrowserNone, OSNone, DeviceUnknown, BotLikelyAutomated, 0}
	}
	id, cat := b.MatchUA(ua)
	if id != 0 {
		return OfBot(id, cat)
	}
	var buf [MaxBytes]byte
	lower := lowerUA(&buf, ua)
	info := Info{Bot: cat, Browser: BrowserNone, OS: OSNone, Device: DeviceUnknown}
	switch {
	case cat == BotLikelyBrowser:
		info.Class = ClassBrowser
		info.Browser, info.OS, info.Device = browserOf(lower), osOf(lower), deviceOf(lower)
	case saysBot(lower):
		info.Class = ClassBotUnverified // claims to be a bot the catalogue does not know
	default:
		info.Class = ClassOther
	}
	return info
}

// lowerUA returns the start of a user agent in lower case, in buf.
func lowerUA(buf *[MaxBytes]byte, ua string) []byte {
	b := buf[:copy(buf[:], ua)]
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return b
}

// saysBot: a user agent in lower case calls itself a bot.
func saysBot(b []byte) bool { return has(b, "bot") || has(b, "crawler") || has(b, "spider") }

// OfBot is the classification of a user agent that names catalogue
// entry id of category cat: tools and scanners are tool, every other entry
// a bot (bot_verified is decided per request from the address).
func OfBot(id uint16, cat int) Info {
	info := Info{Bot: cat, ID: id, Browser: BrowserNone, OS: OSNone, Device: DeviceUnknown, Class: ClassBotUnverified}
	if cat == BotTool || cat == BotScanner {
		info.Class = ClassTool
	}
	return info
}

func has(b []byte, s string) bool { return bytes.Contains(b, []byte(s)) }

func browserOf(b []byte) int {
	switch {
	case has(b, "samsungbrowser"):
		return BrowserSamsung
	case has(b, "edg/") || has(b, "edge/") || has(b, "edga/") || has(b, "edgios/"):
		return BrowserEdge
	case has(b, "opr/") || has(b, "opera"):
		return BrowserOpera
	case has(b, "firefox/") || has(b, "fxios/"):
		return BrowserFirefox
	case has(b, "crios/") || has(b, "chrome/") || has(b, "chromium/"):
		return BrowserChrome
	case has(b, "msie ") || has(b, "trident/"):
		return BrowserIE
	case has(b, "safari/"):
		return BrowserSafari
	}
	return BrowserOther
}

func osOf(b []byte) int {
	switch {
	case has(b, "windows"):
		return OSWindows
	case has(b, "iphone") || has(b, "ipad") || has(b, "ipod"):
		return OSIOS
	case has(b, "android"):
		return OSAndroid
	case has(b, "cros "):
		return OSChromeOS
	case has(b, "mac os x") || has(b, "macintosh"):
		return OSMacOS
	case has(b, "linux") || has(b, "x11"):
		return OSLinux
	}
	return OSOther
}

func deviceOf(b []byte) int {
	switch {
	case has(b, "ipad") || has(b, "tablet") || (has(b, "android") && !has(b, "mobile")):
		return DeviceTablet
	case has(b, "mobi") || has(b, "iphone") || has(b, "ipod"):
		return DeviceMobile
	case has(b, "windows") || has(b, "macintosh") || has(b, "x11") || has(b, "linux") || has(b, "cros "):
		return DeviceDesktop
	}
	return DeviceOther
}

var _ Matcher = NoBots{}
