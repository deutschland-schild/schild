package demo

import (
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/testlab/traffic/internal/attacks"
	"github.com/deutschland-schild/schild/testlab/traffic/internal/req"
)

// Scene is one thing the presenter shows.
type Scene struct {
	Name   string // for --play
	Title  string
	Hint   string // what to say or click, with the German names of the dashboard
	Steps  func(seed int64) []Step
	Expect Expectation
}

// Expectation is what the gateway does in a scene while nobody has changed a setting.
type Expectation struct {
	Status   int // that many answers have it:
	AtLeast  int
	Scenario string // behaviour scenario that the dashboard lists afterwards, "" for none
}

// Scenes are in the order of the story: what is blocked at once, what the gateway is still
// learning, and what the presenter switches on.
func Scenes() []Scene {
	return []Scene{
		{
			Name: "injection", Title: "SQL injection, XSS and path traversal against the shop",
			Hint:   "Ereignisse: blocked at once, every block page has an incident number",
			Steps:  injection,
			Expect: Expectation{Status: 403, AtLeast: 20},
		},
		{
			Name: "scanner", Title: "A scanner looks for forgotten files",
			Hint:   "Ereignisse: known files are blocked. The pattern path_probing is detected, it blocks after the 14 days of learning",
			Steps:  scanner,
			Expect: Expectation{Status: 403, AtLeast: 15, Scenario: "path_probing"},
		},
		{
			Name: "bruteforce", Title: "One client guesses the password of one customer",
			Hint:   "Ereignisse: 429 from the 11th attempt in a minute, from the first day on",
			Steps:  bruteforce,
			Expect: Expectation{Status: 429, AtLeast: 20, Scenario: "login_bruteforce"},
		},
		{
			Name: "stuffing", Title: "Twelve clients try leaked logins, each below the limit",
			Hint:   "Ereignisse: credential_stuffing is detected (would block), it blocks after the 14 days of learning",
			Steps:  stuffing,
			Expect: Expectation{Status: 401, AtLeast: 100, Scenario: "credential_stuffing"},
		},
		{
			Name: "scraper", Title: "One client copies the whole shop",
			Hint:   "Zugriffe of the shop: one address stands out. Nothing is blocked",
			Steps:  scraper,
			Expect: Expectation{Status: 200, AtLeast: 200},
		},
		{
			Name: "crawlers", Title: "AI crawlers read the website of the club",
			Hint:   "Play it, click \"KI-Training blocken\" on the page KI-Crawler of " + Club + ", play it again: 403",
			Steps:  crawlers,
			Expect: Expectation{Status: 200, AtLeast: 55},
		},
		{
			Name: "headless", Title: "Automated browsers open the website of the pool",
			Hint:   "Play it, set Browser-Prüfung to \"Immer\" on the page Zugriffsschutz of " + Pool + ", play it again: 403",
			Steps:  headless,
			Expect: Expectation{Status: 200, AtLeast: 35},
		},
		{
			Name: "slow", Title: "The timetable API becomes slow",
			Hint:   "Zugriffe of the API: response times rise, nothing is blocked",
			Steps:  slow,
			Expect: Expectation{Status: 200, AtLeast: 35},
		},
	}
}

func injection(seed int64) []Step {
	rng := newRand(seed)
	clients := []string{attacker(seed, 0), attacker(seed, 1), attacker(seed, 2)}
	var out []Step
	for _, r := range attacks.Web(seed, "demo", []string{Shop}, 30) {
		r.SrcIP = pick(rng, clients)
		out = append(out, Step{Request: r, After: 400 * time.Millisecond})
	}
	return out
}

func scanner(seed int64) []Step {
	paths := []string{
		"/.env", "/.git/config", "/.git/HEAD", "/.aws/credentials", "/.htpasswd", "/.svn/entries", "/.ssh/id_rsa", "/wp-config.php.bak",
		"/backup.sql", "/dump.sql", "/database.sql", "/backup.zip", "/site.tar.gz", "/config.php.bak", "/.env.local", "/.env.production",
		"/phpmyadmin/", "/pma/", "/adminer.php", "/phpinfo.php", "/server-status", "/actuator/env", "/admin/", "/administrator/", "/cgi-bin/test.cgi",
		"/old/", "/test/", "/tmp/", "/vendor/phpunit/phpunit/phpunit.xml", "/composer.lock", "/web.config", "/.DS_Store", "/debug", "/console", "/api/swagger.json",
	}
	return steps(len(paths), 300*time.Millisecond, func(i int) req.Request {
		return get(Club, paths[i], attacker(seed, 0), "Mozilla/5.0 (compatible; filefinder/2.1)", "*/*")
	})
}

func bruteforce(seed int64) []Step {
	return steps(40, 400*time.Millisecond, func(i int) req.Request {
		return login(attacker(seed, 0), "python-requests/2.32.3", "kundin", fmt.Sprintf("sommer%d", 1990+i))
	})
}

func stuffing(seed int64) []Step {
	const clients = 12
	return steps(clients*10, 350*time.Millisecond, func(i int) req.Request {
		return login(attacker(seed, i%clients), browsers[i%clients%len(browsers)], fmt.Sprintf("person%03d", i), "geheim123")
	})
}

func scraper(seed int64) []Step {
	return steps(240, 100*time.Millisecond, func(i int) req.Request {
		return get(Shop, fmt.Sprintf("/produkte/%d", i%products+1), attacker(seed, 0), browsers[0], "text/html")
	})
}

func crawlers(seed int64) []Step {
	return steps(60, 250*time.Millisecond, func(i int) req.Request {
		bot := i % len(aiCrawlers)
		return get(Club, fmt.Sprintf("/blog/%d", i+1), attacker(seed, bot), aiCrawlers[bot], "text/html")
	})
}

func headless(seed int64) []Step {
	paths := pages[Pool]
	return steps(40, 300*time.Millisecond, func(i int) req.Request {
		return get(Pool, paths[i%len(paths)], attacker(seed, i%4),
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36", "text/html")
	})
}

func slow(seed int64) []Step {
	rng := newRand(seed)
	return steps(40, 500*time.Millisecond, func(int) req.Request {
		return get(Timetable, "/v1/stoerungen", address(visitorNetworks[0], rng, 1, 254), "FahrplanApp/4.2 (Android 16)", "application/json")
	})
}

func steps(n int, after time.Duration, request func(i int) req.Request) []Step {
	out := make([]Step, n)
	for i := range out {
		out[i] = Step{Request: request(i), After: after}
	}
	return out
}

// attacker is the i-th address of a scene. Another seed gives others, so a scene that is played
// again does not meet the limits its last run has used up.
func attacker(seed int64, i int) string {
	const first, count = 100, 155
	return fmt.Sprintf(attackerNetwork, first+(int(uint64(seed)%count)*13+i)%count) //nolint:gosec // a negative seed is another one
}
