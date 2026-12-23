package impl

import (
	"net/netip"
	"testing"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

// googleAddr returns an address inside the shipped googlebot snapshot.
func googleAddr(t *testing.T) netip.Addr {
	t.Helper()
	for _, r := range bots.SharedBotDetector().Catalogue().Ranges {
		if r.ID == "googlebot" {
			for _, s := range r.Prefixes {
				if p := netip.MustParsePrefix(s); p.Addr().Is4() {
					return p.Addr().Next()
				}
			}
		}
	}
	t.Fatal("no googlebot prefix")
	return netip.Addr{}
}

const googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

// newTestRecorder is a recorder with the bot catalogue of the build.
func newTestRecorder(now time.Time) *recorder {
	r := newRecorder(now, sites.Slots, cm.SiteTopK)
	r.userAgents.Store(newUserAgentCache(bots.SharedBotDetector()))
	return r
}

// classifyUA classifies a user agent with the bot catalogue of the build.
func classifyUA(ua string) uaclass.Info { return uaclass.Classify(bots.SharedBotDetector(), ua) }

func uaClassCounts(rc *recorder) [6]int64 {
	var out [6]int64
	for i := range rc.shards {
		for c := range out {
			out[c] += rc.shards[i].cur.dimensions.uaClass[c][0]
		}
	}
	return out
}

// A Googlebot from Google's published range counts as bot_verified, the
// same User-Agent from elsewhere as bot_unverified; the bot category stays
// search_engine either way. The monitor's engine is the one UseBots set.
func TestRecordBotVerification(t *testing.T) {
	cat := bots.SharedBotDetector().Catalogue()
	gen, err := msg.ParseTime(cat.GeneratedAt)
	if err != nil {
		t.Fatal(err)
	}
	now := gen.Add(time.Hour)
	e, err := bots.NewBotDetectorFromCatalogue(cat, bots_config.BotsConfig{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	m := &Monitor{recorder: newTestRecorder(now)}
	m.UseBots(e)
	if m.recorder.userAgents.Load().bots != BotCatalogue(e) {
		t.Fatal("UseBots")
	}
	rc := m.recorder
	in, out := googleAddr(t), netip.MustParseAddr("192.0.2.10")
	q := monitoring.Request{R: newReq("/", googlebotUA, ""), Class: monitoring.Forwarded, Status: 200, Client: in}
	rc.record(&q)
	q.Client = out
	rc.record(&q)
	q.Client = in
	q.R = newReq("/", chromeUA, "")
	rc.record(&q)
	got := uaClassCounts(rc)
	if got[uaclass.ClassBotVerified] != 1 || got[uaclass.ClassBotUnverified] != 1 || got[uaclass.ClassBrowser] != 1 {
		t.Errorf("ua_class counts %v", got)
	}
	bi := m.ClassifyBot(googlebotUA, in)
	if b := e.Bot(bi.ID); b == nil || b.ID != "googlebot" || cm.BotCategories[bi.Category] != "search_engine" || bi.Verification != bots.VerificationVerified {
		t.Errorf("ClassifyBot from the range: %+v", bi)
	}
	if bi := m.ClassifyBot(googlebotUA, netip.MustParseAddr("2001:db8::1")); bi.Verification != bots.VerificationMismatch {
		t.Errorf("ClassifyBot spoofed IPv6: %+v", bi)
	}
	if bi := m.ClassifyBot(chromeUA, in); bi.ID != 0 || bi.Verification != bots.VerificationNone || cm.BotCategories[bi.Category] != "likely_browser" {
		t.Errorf("ClassifyBot browser: %+v", bi)
	}
}

// Recording a verified bot request (address in the range) does not allocate.
func TestRecordVerifiedBotDoesNotAllocate(t *testing.T) {
	rc := newTestRecorder(time.Now())
	q := monitoring.Request{R: newReq("/robots.txt", googlebotUA, ""), Class: monitoring.Forwarded, Status: 200, Timed: true, Client: googleAddr(t), Country: "US", ASN: 15169, ASOrg: "Google LLC", NetClass: "hosting"}
	for i := 0; i < len(rc.shards)*2; i++ {
		rc.record(&q)
	}
	if n := testing.AllocsPerRun(1000, func() { rc.record(&q) }); n != 0 {
		t.Errorf("Record of a bot allocates %.1f times per request", n)
	}
}

// Without a bot catalogue nobody is named or verified. What calls itself a bot
// is no browser all the same, so the number of visitors stays right.
func TestWithoutBots(t *testing.T) {
	m := &Monitor{recorder: newTestRecorder(time.Now())}
	in := googleAddr(t)
	m.ClassifyBot(googlebotUA, in) // now in the cache
	if !m.BotVerification() {
		t.Error("no verification with the catalogue of the build")
	}
	m.UseBots(nil)
	if m.BotVerification() {
		t.Error("verification without a catalogue")
	}
	for ua, want := range map[string][2]string{
		googlebotUA:                           {"bot_unverified", "likely_automated"},
		"Mozilla/5.0 (compatible; MyCrawler)": {"bot_unverified", "likely_automated"},
		chromeUA:                              {"browser", "likely_browser"},
		"curl/8.5.0":                          {"other", "likely_automated"},
		"":                                    {"none", "likely_automated"},
	} {
		for range 2 { // miss, then hit
			got := m.ClassifyBot(ua, in)
			if got.ID != 0 || got.Verification != 0 || cm.BotCategories[got.Category] != want[1] || uaclass.Name(nil, ua) != want[0] {
				t.Errorf("%q: %+v, class %s, want %v", ua, got, uaclass.Name(nil, ua), want)
			}
		}
	}
	// And back: the cache holds nothing of the time without.
	m.UseBots(bots.SharedBotDetector())
	if got := m.ClassifyBot(googlebotUA, in); got.ID == 0 {
		t.Errorf("with the catalogue again: %+v", got)
	}
	r := newReq("/", chromeUA, "")
	m.UseBots(nil)
	q := monitoring.Request{R: r, Class: monitoring.Forwarded, Status: 200, Client: in}
	m.recorder.record(&q)
	if n := testing.AllocsPerRun(1000, func() { m.recorder.record(&q) }); n != 0 {
		t.Errorf("record without a catalogue allocates %.1f times", n)
	}
}
