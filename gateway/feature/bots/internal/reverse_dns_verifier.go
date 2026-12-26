package internal

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// reverseDNSVerifier is FCrDNS (bots.verify.fcrdns, off by default). It asks the system
// resolver for the name of a client that claims to be a bot with rdns_suffixes, and
// whether that name leads back to the address. This sends addresses of visitors (of
// requests with the user agent of a bot only) to the resolver, which is why it is off by
// default.
//
// No request waits for a lookup: checkNames reads a bounded cache in memory and queues a
// missing address. One worker looks the queue up at a fixed rate.
type reverseDNSVerifier struct {
	// dependencies
	now func() time.Time
	// The resolver. Tests replace it.
	lookupAddr     func(ctx context.Context, addr string) ([]string, error)
	lookupIP       func(ctx context.Context, network, host string) ([]netip.Addr, error)
	lookupInterval time.Duration

	// instantiated
	queue chan netip.Addr

	// state
	namesLock sync.RWMutex // for namesOf
	namesOf   map[netip.Addr]confirmedNames
}

// confirmedNames are the names of one address that lead back to it. None is an answer too:
// it keeps the address from being asked again at once.
type confirmedNames struct {
	names     [maxNamesKept]string // forward-confirmed, lower case, no trailing dot
	count     uint8
	expiresAt int64 // unix seconds
}

const (
	maxQueuedLookups      = 256 // more are dropped
	maxCachedAddresses    = 8192
	namesTTL              = time.Hour
	noNamesTTL            = 10 * time.Minute // no name leads back, or the lookup failed
	defaultLookupInterval = 50 * time.Millisecond
	lookupTimeout         = 2 * time.Second
	maxNamesChecked       = 4 // per address
	maxNamesKept          = 2 // per address
)

func newReverseDNSVerifier(now func() time.Time) *reverseDNSVerifier {
	r := net.DefaultResolver
	return &reverseDNSVerifier{namesOf: map[netip.Addr]confirmedNames{}, queue: make(chan netip.Addr, maxQueuedLookups), now: now,
		lookupAddr: r.LookupAddr, lookupIP: r.LookupNetIP, lookupInterval: defaultLookupInterval}
}

// checkNames returns 1 when a confirmed name ends in one of the suffixes, 2 when none
// does, and 0 when no name is known. Then the address is queued.
func (v *reverseDNSVerifier) checkNames(client netip.Addr, suffixes []string) int {
	v.namesLock.RLock()
	cached, ok := v.namesOf[client]
	v.namesLock.RUnlock()
	if !ok || cached.expiresAt < v.now().Unix() {
		select {
		case v.queue <- client:
		default: // queue full: try again with a later request
		}
		return 0
	}
	if cached.count == 0 {
		return 0
	}
	for _, name := range cached.names[:cached.count] {
		for _, suffix := range suffixes {
			if name == suffix || len(name) > len(suffix) && strings.HasSuffix(name, suffix) && name[len(name)-len(suffix)-1] == '.' {
				return 1
			}
		}
	}
	return 2
}

func (v *reverseDNSVerifier) run(ctx context.Context) {
	ticker := time.NewTicker(v.lookupInterval)
	defer ticker.Stop()
	for {
		var client netip.Addr
		select {
		case <-ctx.Done():
			return
		case client = <-v.queue:
		}
		v.namesLock.RLock()
		cached, ok := v.namesOf[client]
		v.namesLock.RUnlock()
		if ok && cached.expiresAt >= v.now().Unix() {
			continue // answered meanwhile (queued twice)
		}
		select { // rate limit
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		v.store(client, v.resolve(ctx, client))
	}
}

func (v *reverseDNSVerifier) resolve(ctx context.Context, client netip.Addr) confirmedNames {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	var confirmed confirmedNames
	names, err := v.lookupAddr(ctx, client.String())
	if err != nil {
		names = nil
	}
	if len(names) > maxNamesChecked {
		names = names[:maxNamesChecked]
	}
	for _, name := range names {
		if confirmed.count == maxNamesKept {
			break
		}
		ips, err := v.lookupIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if ip.Unmap() == client {
				confirmed.names[confirmed.count] = strings.TrimSuffix(strings.Map(lowerASCII, name), ".")
				confirmed.count++
				break
			}
		}
	}
	ttl := namesTTL
	if confirmed.count == 0 {
		ttl = noNamesTTL
	}
	confirmed.expiresAt = v.now().Add(ttl).Unix()
	return confirmed
}

func (v *reverseDNSVerifier) store(client netip.Addr, confirmed confirmedNames) {
	v.namesLock.Lock()
	defer v.namesLock.Unlock()
	if len(v.namesOf) >= maxCachedAddresses {
		now := v.now().Unix()
		for address, stored := range v.namesOf {
			if stored.expiresAt < now {
				delete(v.namesOf, address)
			}
		}
		for address := range v.namesOf { // still full: drop an arbitrary eighth
			if len(v.namesOf) < maxCachedAddresses*7/8 {
				break
			}
			delete(v.namesOf, address)
		}
	}
	v.namesOf[client] = confirmed
}

func (v *reverseDNSVerifier) size() int {
	v.namesLock.RLock()
	defer v.namesLock.RUnlock()
	return len(v.namesOf)
}
