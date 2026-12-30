package internal

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/requests"
)

// addressRanges are the published ranges in use, in the order of the catalogue. A fetch
// replaces them as a whole.
type addressRanges struct {
	sets []addressRangeSet
}

// addressRangeSet has the ranges of one list as sorted, merged intervals: a lookup is a
// binary search without allocation.
type addressRangeSet struct {
	id, operator string
	fetchedAt    time.Time
	source       string // release | fetch
	ipv4         []ipv4Interval
	ipv6         []ipv6Interval
}

type ipv4Interval struct{ first, last uint32 }

type ipv6Interval struct{ first, last uint128 }

type uint128 struct{ hi, lo uint64 }

func newAddressRangeSet(published *bots.RangeSet, source string) (addressRangeSet, error) {
	set := addressRangeSet{id: published.ID, operator: published.Operator, source: source}
	fetchedAt, err := msg.ParseTime(published.FetchedAt)
	if err != nil {
		return set, fmt.Errorf("range set %s: %w", published.ID, err)
	}
	set.fetchedAt = fetchedAt
	for _, text := range published.Prefixes {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return set, fmt.Errorf("range set %s: %w", published.ID, err)
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4() {
			first := binary.BigEndian.Uint32(prefix.Addr().AsSlice())
			last := first | uint32(uint64(1)<<(32-prefix.Bits())-1)
			set.ipv4 = append(set.ipv4, ipv4Interval{first, last})
			continue
		}
		octets := prefix.Addr().As16()
		first := uint128{binary.BigEndian.Uint64(octets[:8]), binary.BigEndian.Uint64(octets[8:])}
		last := first
		hostBits := 128 - prefix.Bits()
		switch {
		case hostBits >= 128:
			last = uint128{^uint64(0), ^uint64(0)}
		case hostBits >= 64:
			last.lo = ^uint64(0)
			last.hi |= uint64(1)<<(hostBits-64) - 1
		default:
			last.lo |= uint64(1)<<hostBits - 1
		}
		set.ipv6 = append(set.ipv6, ipv6Interval{first, last})
	}
	sort.Slice(set.ipv4, func(i, j int) bool { return set.ipv4[i].first < set.ipv4[j].first })
	sort.Slice(set.ipv6, func(i, j int) bool { return set.ipv6[i].first.less(set.ipv6[j].first) })
	set.ipv4 = mergeIPv4(set.ipv4)
	set.ipv6 = mergeIPv6(set.ipv6)
	return set, nil
}

func mergeIPv4(s []ipv4Interval) []ipv4Interval {
	out := s[:0]
	for _, x := range s {
		if n := len(out); n > 0 && (x.first <= out[n-1].last || out[n-1].last != ^uint32(0) && x.first == out[n-1].last+1) {
			if x.last > out[n-1].last {
				out[n-1].last = x.last
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

func mergeIPv6(s []ipv6Interval) []ipv6Interval {
	out := s[:0]
	for _, x := range s {
		if n := len(out); n > 0 && !out[n-1].last.less(x.first) {
			if out[n-1].last.less(x.last) {
				out[n-1].last = x.last
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

func (a uint128) less(b uint128) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }

// contains takes an unmapped address: IPv4 must not come as IPv6.
func (s *addressRangeSet) contains(client netip.Addr) bool {
	switch {
	case client.Is4():
		b := client.As4()
		x := binary.BigEndian.Uint32(b[:])
		intervals := s.ipv4
		i, j := 0, len(intervals) // the first interval that begins after x
		for i < j {
			h := int(uint(i+j) >> 1)
			if intervals[h].first <= x {
				i = h + 1
			} else {
				j = h
			}
		}
		return i > 0 && x <= intervals[i-1].last
	case client.Is6():
		b := client.As16()
		x := uint128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
		intervals := s.ipv6
		i, j := 0, len(intervals)
		for i < j {
			h := int(uint(i+j) >> 1)
			if !x.less(intervals[h].first) {
				i = h + 1
			} else {
				j = h
			}
		}
		return i > 0 && !intervals[i-1].last.less(x)
	}
	return false
}

func (s *addressRangeSet) info(now time.Time) requests.RangeInfo {
	return requests.RangeInfo{ID: s.id, Operator: s.operator, FetchedAt: msg.FormatTime(s.fetchedAt), Stale: now.Sub(s.fetchedAt) > bots.StaleAfter, Source: s.source}
}
