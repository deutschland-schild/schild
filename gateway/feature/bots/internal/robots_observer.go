package internal

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/deutschland-schild/schild/contract/websites"
)

// RobotsObserver reads the robots.txt of each website, to show which bots do not keep to
// it. Nothing is enforced. Once an hour it asks the upstream of the website through a
// FetchRobots, never the port of the gateway, so the fetch is not inspected, counted or
// logged as a request.
//
// What the answers mean:
//
//   - 2xx: the parsed file, up to maxRobotsBytes
//   - 4xx except 429: everything is allowed (RFC 9309 "unavailable")
//   - 3xx that is not followed, 429, 5xx and network errors: the last good copy stays.
//     Without one the website is unknown ("unklar")
type RobotsObserver struct {
	// dependencies
	fetch        FetchRobots
	listWebsites func() []ObservedWebsite                   // asked before each round
	websites     *atomic.Pointer[map[string]*websiteRobots] // by id, in BotsState
	schedule     *sharedSchedule                            // in BotsState
	now          func() time.Time
	interval     time.Duration
	timeout      time.Duration

	// state
	startLock sync.Mutex         // for cancel
	cancel    context.CancelFunc // nil before start
	running   sync.WaitGroup
}

// ObservedWebsite is a website whose robots.txt is read. ID is its id in
// contract/websites, Host the Host header for the upstream ("": the host of the upstream).
type ObservedWebsite struct {
	ID   string
	Host string
}

// FetchRobots fetches /robots.txt of the website with a Host header. The caller closes the
// body.
type FetchRobots func(ctx context.Context, host string) (*http.Response, error)

// websiteRobots has the last good copy of one website, nil while there is none.
type websiteRobots struct {
	host     string
	lastCopy atomic.Pointer[robotsCopy]
}

// robotsCopy is what a website last answered. Without a file everything is allowed.
type robotsCopy struct {
	file      *robotsFile
	fetchedAt time.Time
}

const robotsInterval = time.Hour

const robotsUserAgent = "schild-robots/0.1 (robots.txt observation)"

// newRobotsObserver fetches nothing before start or Refresh.
func newRobotsObserver(sites []ObservedWebsite, fetch FetchRobots) *RobotsObserver {
	r := newRobotsObserverWithState(NewBotsState(time.Now), func() []ObservedWebsite { return sites }, fetch)
	r.ReplaceWebsites(sites)
	return r
}

// newRobotsObserverWithState goes on with the copies the one of the config before has read.
func newRobotsObserverWithState(state *BotsState, listWebsites func() []ObservedWebsite, fetch FetchRobots) *RobotsObserver {
	return &RobotsObserver{fetch: fetch, listWebsites: listWebsites, websites: &state.robots, schedule: &state.fetchRobots, now: time.Now, interval: robotsInterval, timeout: 10 * time.Second}
}

// observedWebsitesOf lists the websites schild sees (protected or partial), each with its
// first host that is not a wildcard. The website "default" of proxy mode (no
// upstream.site_hosts) keeps the host of the upstream; others without a usable host are
// left out.
func observedWebsitesOf(all []websites.Website) []ObservedWebsite {
	var out []ObservedWebsite
	for _, website := range all {
		if website.Protection == websites.Unprotected {
			continue
		}
		host := ""
		for _, candidate := range website.Hosts {
			if !strings.Contains(candidate, "*") {
				host = candidate
				break
			}
		}
		if host == "" && website.ID != websites.DefaultID {
			continue
		}
		out = append(out, ObservedWebsite{ID: website.ID, Host: host})
	}
	return out
}

// ReplaceWebsites keeps the last copy of a website that was observed before.
func (r *RobotsObserver) ReplaceWebsites(websites []ObservedWebsite) {
	old := r.websites.Load()
	next := make(map[string]*websiteRobots, len(websites))
	for _, website := range websites {
		if website.ID == "" {
			continue
		}
		if old != nil {
			if kept := (*old)[website.ID]; kept != nil && kept.host == website.Host {
				next[website.ID] = kept
				continue
			}
		}
		next[website.ID] = &websiteRobots{host: website.Host}
	}
	r.websites.Store(&next)
}

// disallowed reports whether the robots.txt of a website disallows path for a bot
// (robots_token in the catalogue; upper and lower case are the same). The group "*" counts
// when the file names no group for the bot. known is false while there is no copy. path is
// that of the request, without the query. It does not allocate for tokens up to 64 bytes
// and paths up to 2 KiB.
func (r *RobotsObserver) disallowed(website, robotsToken, path string) (disallowed bool, known bool) {
	websites := r.websites.Load()
	if websites == nil {
		return false, false
	}
	robots := (*websites)[website]
	if robots == nil {
		return false, false
	}
	current := robots.lastCopy.Load()
	if current == nil {
		return false, false
	}
	if current.file == nil {
		return false, true // 4xx: everything allowed
	}
	var tokenBuffer [64]byte
	token := tokenBuffer[:0]
	if len(robotsToken) <= len(tokenBuffer) {
		for i := 0; i < len(robotsToken); i++ {
			token = append(token, byte(lowerASCII(rune(robotsToken[i]))))
		}
	}
	if needsNormalize(path) {
		var pathBuffer [2048]byte
		normalized := appendNormalized(pathBuffer[:0], path)
		path = unsafe.String(unsafe.SliceData(normalized), len(normalized))
		return current.file.disallowedFor(token, path), true
	}
	return current.file.disallowedFor(token, path), true
}

// fetchedAt is when the robots.txt of a website was last read (zero: never).
func (r *RobotsObserver) fetchedAt(website string) time.Time {
	websites := r.websites.Load()
	if websites == nil {
		return time.Time{}
	}
	if robots := (*websites)[website]; robots != nil {
		if current := robots.lastCopy.Load(); current != nil {
			return current.fetchedAt
		}
	}
	return time.Time{}
}

// start reads every robots.txt when it is due, until ctx ends or close.
func (r *RobotsObserver) start(ctx context.Context) {
	r.startLock.Lock()
	defer r.startLock.Unlock()
	if r.cancel != nil {
		return
	}
	ctx, r.cancel = context.WithCancel(ctx)
	r.running.Add(1)
	go func() {
		defer r.running.Done()
		r.schedule.run(ctx, r.interval, func(ctx context.Context) {
			r.ReplaceWebsites(r.listWebsites())
			r.Refresh(ctx)
		})
	}()
}

func (r *RobotsObserver) close() {
	r.startLock.Lock()
	c := r.cancel
	r.startLock.Unlock()
	if c != nil {
		c()
	}
	r.running.Wait()
}

// Refresh reads the robots.txt of every website once, one after the other.
func (r *RobotsObserver) Refresh(ctx context.Context) {
	websites := r.websites.Load()
	if websites == nil {
		return
	}
	for _, website := range *websites {
		if ctx.Err() != nil {
			return
		}
		r.refreshWebsite(ctx, website)
	}
}

func (r *RobotsObserver) refreshWebsite(ctx context.Context, website *websiteRobots) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	response, err := r.fetch(ctx, website.host)
	if err != nil {
		return // keep the last good copy
	}
	defer response.Body.Close()
	switch status := response.StatusCode; {
	case status >= 200 && status < 300:
		body, err := io.ReadAll(io.LimitReader(response.Body, maxRobotsBytes))
		if err != nil {
			return
		}
		website.lastCopy.Store(&robotsCopy{file: parseRobots(body), fetchedAt: r.now()})
	case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
		website.lastCopy.Store(&robotsCopy{fetchedAt: r.now()})
	}
}

// newUpstreamFetch reads /robots.txt from the upstream set in bots.robots_upstream, with
// the Host header the reverse proxy of the gateway would send, but not through the gateway:
// no proxy from the environment, at most 5 redirects, and only to the same upstream. A
// redirect to the public host would come back through the gateway, so it is not followed,
// and that website stays unknown.
func newUpstreamFetch(upstreamURL string, timeout time.Duration) (FetchRobots, error) {
	upstream, err := url.Parse(upstreamURL)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return nil, errors.New("robots: upstream must be http(s)://host[:port]")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	target := upstream.ResolveReference(&url.URL{Path: "/robots.txt"})
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != upstream.Scheme || req.URL.Host != upstream.Host {
			return http.ErrUseLastResponse
		}
		req.Host = via[0].Host
		return nil
	}}
	return func(ctx context.Context, host string) (*http.Response, error) {
		return requestRobots(ctx, client, target.String(), host)
	}, nil
}

func requestRobots(ctx context.Context, client *http.Client, target, host string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if host != "" {
		request.Host = host
		request.Header.Set("X-Forwarded-Host", host)
	}
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("User-Agent", robotsUserAgent)
	request.Header.Set("Accept", "text/plain, */*;q=0.5")
	return client.Do(request)
}
