package demo

import (
	"fmt"
	"iter"
	"math/rand/v2"
	"time"

	"github.com/deutschland-schild/schild/testlab/traffic/internal/req"
)

// Step is one request and the pause before it. The address of the client is Request.SrcIP.
type Step struct {
	Request req.Request
	After   time.Duration
}

// Sessions that run at the same time, and the mean pause between two requests of all of them. So
// a visitor sends about one request every two seconds, and all together about 25 a second.
const (
	openSessions = 50
	meanPause    = 40 * time.Millisecond
)

// The attackers and bots have the hosting network of the geo fixture, each its own half, so that
// a scene never blocks a client of the background.
const (
	botNetwork      = "203.0.113.%d" // 1 to 99
	attackerNetwork = "203.0.113.%d" // 100 to 254
)

var visitorNetworks = []string{"198.51.100.%d", "198.51.100.%d", "192.0.2.%d"}

var browsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
}

// Bots whose operators publish no addresses. The gateway says "claimed" about them, which is
// true. A Googlebot from a documentation range would be an impersonator.
var (
	searchEngines = []string{"Mozilla/5.0 (compatible; Qwantbot/1.0)", "Mozilla/5.0 (compatible; SeekportBot)", "Mozilla/5.0 (compatible; Bravebot/1.0)"}
	aiCrawlers    = []string{
		"Mozilla/5.0 (compatible; ClaudeBot/1.0)", "Mozilla/5.0 (compatible; Bytespider)", "meta-externalagent/1.1",
		"Mozilla/5.0 (compatible; Diffbot/0.1)", "Mozilla/5.0 (compatible; TikTokSpider)",
	}
)

var pages = map[string][]string{
	Shop: {"/", "/produkte/1", "/produkte/2", "/produkte/3", "/produkte/17", "/produkte/42", "/login"},
	Pool: {"/", "/kurse", "/preise", "/oeffnungszeiten"},
	Club: {"/", "/blog/1", "/blog/2", "/blog/3", "/termine", "/kontakt"},
}

// Background is the everyday traffic, without an end. The same seed gives the same requests.
func Background(seed int64) iter.Seq[Step] {
	return func(yield func(Step) bool) {
		rng := newRand(seed)
		sessions := make([][]req.Request, openSessions)
		for {
			i := rng.IntN(openSessions)
			if len(sessions[i]) == 0 {
				sessions[i] = newSession(rng)
			}
			step := Step{Request: sessions[i][0], After: time.Duration(rng.ExpFloat64() * float64(meanPause))}
			sessions[i] = sessions[i][1:]
			if !yield(step) {
				return
			}
		}
	}
}

// newSession is what one client does in a row.
func newSession(rng *rand.Rand) []req.Request {
	website := pick(rng, []string{Shop, Shop, Pool, Club})
	switch n := rng.IntN(100); {
	case n < 70:
		return visit(rng, website, address(pick(rng, visitorNetworks), rng, 1, 254), pick(rng, browsers))
	case n < 82:
		client := address(pick(rng, visitorNetworks), rng, 1, 254)
		return repeat(3+rng.IntN(6), func(int) req.Request {
			return get(Timetable, pick(rng, []string{"/v1/abfahrten", "/v1/abfahrten", "/v1/haltestellen"}), client, "FahrplanApp/4.2 (Android 16)", "application/json")
		})
	case n < 92:
		return crawl(rng, website, pick(rng, searchEngines))
	default:
		return crawl(rng, website, pick(rng, aiCrawlers))
	}
}

func visit(rng *rand.Rand, website, client, browser string) []req.Request {
	const html, any = "text/html,application/xhtml+xml", "*/*"
	out := []req.Request{
		get(website, "/", client, browser, html),
		get(website, "/assets/style.css", client, browser, any),
		get(website, "/assets/logo.svg", client, browser, any),
	}
	for range 1 + rng.IntN(5) {
		out = append(out, get(website, pick(rng, pages[website]), client, browser, html))
	}
	switch {
	case website == Shop && rng.IntN(4) == 0:
		search := get(website, "/suche", client, browser, html)
		search.Query = "q=" + pick(rng, []string{"honig", "kaese", "kartoffeln", "apfelsaft"})
		out = append(out, search)
	case website == Shop && rng.IntN(6) == 0:
		out = append(out, login(client, browser, customerName, customerPassword))
	case website == Pool && rng.IntN(12) == 0:
		out = append(out, get(website, "/kurse/export.csv", client, browser, any))
	}
	return out
}

func crawl(rng *rand.Rand, website, bot string) []req.Request {
	client := address(botNetwork, rng, 1, 99)
	return repeat(2+rng.IntN(5), func(int) req.Request {
		return get(website, pick(rng, pages[website]), client, bot, "text/html")
	})
}

func get(website, path, client, userAgent, accept string) req.Request {
	return req.Request{
		Method: "GET", Site: website, Path: path, SrcIP: client,
		Headers: map[string]string{"User-Agent": userAgent, "Accept": accept, "Accept-Language": "de-DE,de;q=0.9"},
	}
}

func login(client, userAgent, name, password string) req.Request {
	r := get(Shop, "/login", client, userAgent, "text/html")
	r.Method, r.Body = "POST", []byte("username="+name+"&password="+password)
	r.Headers["Content-Type"] = "application/x-www-form-urlencoded"
	return r
}

func repeat(n int, request func(i int) req.Request) []req.Request {
	out := make([]req.Request, n)
	for i := range out {
		out[i] = request(i)
	}
	return out
}

func address(network string, rng *rand.Rand, first, last int) string {
	return fmt.Sprintf(network, first+rng.IntN(last-first+1))
}

func pick(rng *rand.Rand, from []string) string { return from[rng.IntN(len(from))] }

func newRand(seed int64) *rand.Rand { return rand.New(rand.NewPCG(uint64(seed), 0)) } //nolint:gosec // reproducible traffic, no secret
