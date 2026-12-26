// Package published_ranges knows where the operators of bots publish their address ranges
// (Sources), and downloads them (Fetch). A list with a range that is too broad or not public
// is refused as a whole.
//
// The generator of the catalogue (bots/gen) needs it as well. That is why it does not know
// the catalogue: otherwise nobody could build the first one.
package published_ranges

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Source is where an operator publishes the address ranges of one range set.
type Source struct {
	ID       string
	Operator string
	// URLs are merged into one set. The catalogue's range set names the
	// first (the contract has one url per set); Google publishes its
	// user-triggered fetchers in two lists that apply to the same fetchers.
	URLs []string
	// Format: FormatJSON (Google style {"prefixes":[{"ipv4Prefix":..},
	// {"ipv6Prefix":..}]}) or formatLines (one address or prefix per line).
	Format string
}

// The values of Source.Format.
const (
	FormatJSON  = "json"
	formatLines = "lines"
)

// maxListBytes caps one downloaded range list.
const maxListBytes = 2 << 20

// maxPrefixes per range set (bot-catalogue.schema.json).
const maxPrefixes = 4096

// Sources are the range lists schild knows (checked
// 2026-10-29). Operators without a machine-readable list (Anthropic, Meta,
// Yandex, Baidu, ...) are verified by FCrDNS only (off by default) and are
// otherwise claimed.
var Sources = []Source{
	{ID: "googlebot", Operator: "Google", Format: FormatJSON, URLs: []string{"https://developers.google.com/static/search/apis/ipranges/googlebot.json"}},
	{ID: "google-special", Operator: "Google", Format: FormatJSON, URLs: []string{"https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"}},
	{ID: "google-fetchers", Operator: "Google", Format: FormatJSON, URLs: []string{
		"https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json",
		"https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json",
	}},
	{ID: "bingbot", Operator: "Microsoft", Format: FormatJSON, URLs: []string{"https://www.bing.com/toolbox/bingbot.json"}},
	{ID: "gptbot", Operator: "OpenAI", Format: FormatJSON, URLs: []string{"https://openai.com/gptbot.json"}},
	{ID: "oai-searchbot", Operator: "OpenAI", Format: FormatJSON, URLs: []string{"https://openai.com/searchbot.json"}},
	{ID: "chatgpt-user", Operator: "OpenAI", Format: FormatJSON, URLs: []string{"https://openai.com/chatgpt-user.json"}},
	{ID: "perplexitybot", Operator: "Perplexity", Format: FormatJSON, URLs: []string{"https://www.perplexity.ai/perplexitybot.json"}},
	{ID: "perplexity-user", Operator: "Perplexity", Format: FormatJSON, URLs: []string{"https://www.perplexity.ai/perplexity-user.json"}},
	{ID: "applebot", Operator: "Apple", Format: FormatJSON, URLs: []string{"https://search.developer.apple.com/applebot.json"}},
	{ID: "duckduckgo", Operator: "DuckDuckGo", Format: FormatJSON, URLs: []string{"https://duckduckgo.com/duckduckbot.json"}},
	{ID: "ccbot", Operator: "Common Crawl", Format: FormatJSON, URLs: []string{"https://index.commoncrawl.org/ccbot.json"}},
	{ID: "ahrefs", Operator: "Ahrefs", Format: FormatJSON, URLs: []string{"https://api.ahrefs.com/v3/public/crawler-ip-ranges"}},
	{ID: "mistralai-user", Operator: "Mistral AI", Format: FormatJSON, URLs: []string{"https://mistral.ai/mistralai-user-ips.json"}},
	{ID: "mojeekbot", Operator: "Mojeek", Format: FormatJSON, URLs: []string{"https://www.mojeek.com/mojeekbot.json"}},
	{ID: "uptimerobot", Operator: "UptimeRobot", Format: formatLines, URLs: []string{"https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt"}},
	{ID: "pingdom", Operator: "Pingdom", Format: formatLines, URLs: []string{"https://my.pingdom.com/probes/ipv4", "https://my.pingdom.com/probes/ipv6"}},
}

// parseRangeList reads one downloaded range list.
func parseRangeList(format string, raw []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	switch format {
	case FormatJSON:
		var doc struct {
			Prefixes []struct {
				IPv4 string `json:"ipv4Prefix"`
				IPv6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("range list: %w", err)
		}
		for _, p := range doc.Prefixes {
			for _, s := range []string{p.IPv4, p.IPv6} {
				if s == "" {
					continue
				}
				prefix, err := parsePrefixOrAddress(s)
				if err != nil {
					return nil, err
				}
				out = append(out, prefix)
			}
		}
	case formatLines:
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			if line == "" {
				continue
			}
			prefix, err := parsePrefixOrAddress(line)
			if err != nil {
				return nil, err
			}
			out = append(out, prefix)
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("range list: unknown format %q", format)
	}
	if len(out) == 0 {
		return nil, errors.New("range list: no prefixes")
	}
	return out, nil
}

// Minimum prefix lengths accepted from downloaded range lists so a compromised
// upstream feed cannot whitelist large parts of the internet (e.g. 0.0.0.0/0).
const (
	minIPv4PrefixBits = 16
	minIPv6PrefixBits = 32
)

var (
	carrierNATRange  = netip.MustParsePrefix("100.64.0.0/10")
	thisNetworkRange = netip.MustParsePrefix("0.0.0.0/8")
)

// parsePrefixOrAddress masks host bits and unmaps IPv4 that comes as IPv6.
func parsePrefixOrAddress(text string) (netip.Prefix, error) {
	var prefix netip.Prefix
	if !strings.Contains(text, "/") {
		address, err := netip.ParseAddr(text)
		if err != nil || address.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("range list: %q is no address", text)
		}
		address = address.Unmap()
		prefix = netip.PrefixFrom(address, address.BitLen())
	} else {
		var err error
		prefix, err = netip.ParsePrefix(text)
		if err != nil || prefix.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("range list: %q is no prefix", text)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("range list: %q mixes IPv4 and IPv6", text)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
	}
	if err := refuseBroadOrNotPublic(prefix); err != nil {
		return netip.Prefix{}, err
	}
	return prefix, nil
}

func refuseBroadOrNotPublic(prefix netip.Prefix) error {
	address := prefix.Addr()
	if (address.Is4() && prefix.Bits() < minIPv4PrefixBits) || (address.Is6() && prefix.Bits() < minIPv6PrefixBits) {
		return fmt.Errorf("range list: prefix %s is too broad", prefix)
	}
	if address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() || carrierNATRange.Contains(address) || thisNetworkRange.Contains(address) {
		return fmt.Errorf("range list: prefix %s is not a public range", prefix)
	}
	return nil
}

// canonicalPrefixes sorts and de-duplicates prefixes (IPv4 first) and
// returns them as strings the contract accepts.
func canonicalPrefixes(prefixes []netip.Prefix) []string {
	prefixes = append([]netip.Prefix(nil), prefixes...)
	sort.Slice(prefixes, func(i, j int) bool {
		a, b := prefixes[i], prefixes[j]
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	out := make([]string, 0, len(prefixes))
	var last netip.Prefix
	for i, p := range prefixes {
		if i > 0 && p == last {
			continue
		}
		last = p
		out = append(out, p.String())
	}
	return out
}

// NewHTTPClient is the client for range lists: bounded time, https only,
// same host only on redirects, at most 5 redirects. It uses the default
// transport, so an HTTPS_PROXY of the environment applies.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirect to a non-https URL")
			}
			if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return errors.New("redirect to another host")
			}
			return nil
		},
	}
}

// Fetch downloads every list of source and returns the prefixes sorted and each once, as
// the contract wants them.
func Fetch(ctx context.Context, client *http.Client, source Source, userAgent string) ([]string, error) {
	var all []netip.Prefix
	for _, listURL := range source.URLs {
		raw, err := download(ctx, client, listURL, userAgent, maxListBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", listURL, err)
		}
		prefixes, err := parseRangeList(source.Format, raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", listURL, err)
		}
		all = append(all, prefixes...)
	}
	out := canonicalPrefixes(all)
	if len(out) > maxPrefixes {
		return nil, fmt.Errorf("%s: %d prefixes > %d", source.ID, len(out), maxPrefixes)
	}
	return out, nil
}

func download(ctx context.Context, client *http.Client, listURL, userAgent string, maxBytes int64) ([]byte, error) {
	if parsed, err := url.Parse(listURL); err != nil || parsed.Scheme != "https" {
		return nil, errors.New("not an https URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	return raw, nil
}
