package blockrules

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// KeyOf returns the client key of addr (IPv4 /32 or IPv6 /64) and its prefix
// length.
func KeyOf(addr netip.Addr) (Key, int) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Key{}, 0
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), 32
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p, 64
}

// ParseClientKey parses the client key of a block record (IPv4 address or the
// first address of an IPv6 /64) and checks that it matches bits.
func ParseClientKey(s string, bits int) (Key, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Key{}, false
	}
	k, b := KeyOf(a)
	return k, k.IsValid() && b == bits && k.Addr() == a.Unmap()
}

// BlockSource returns the decision source string for a block's scenario field.
func BlockSource(scenario string) string {
	if strings.HasPrefix(scenario, AgentSource) || scenario == DashboardSource {
		return scenario
	}
	return "behaviour:" + scenario
}

// IsExcepted reports whether an operator exception covers the block source for
// key at now. A manual dashboard block decided by this node itself runs even
// under an exception.
func IsExcepted(key Key, scenario string, own bool, hasException func(addr netip.Addr, source string, now time.Time) bool, now time.Time) bool {
	if hasException == nil || (own && scenario == DashboardSource) {
		return false
	}
	addr := key.Addr()
	return hasException(addr, "behaviour", now) || hasException(addr, BlockSource(scenario), now)
}

// DecodeBlockRecord decodes an incident_blocks cluster record into a Block.
func DecodeBlockRecord(rec *contract.Record, selfOrigin string) (*Block, bool) {
	if rec == nil || rec.Class != contract.ClassIncidentBlocks {
		return nil, false
	}
	b, err := contract.DecodeIncidentBlock(rec)
	if err != nil {
		return nil, false
	}
	key, ok := ParseClientKey(b.Client, b.Bits)
	until, err := time.Parse(time.RFC3339, b.Until)
	since, err2 := time.Parse(time.RFC3339, b.Since)
	if !ok || err != nil || err2 != nil {
		return nil, false
	}
	self := rec.Origin == selfOrigin
	return &Block{
		Key:      key,
		Bits:     b.Bits,
		Scenario: strings.TrimPrefix(b.Source, "behaviour:"),
		Since:    since,
		Until:    until,
		Level:    b.Level,
		Incident: rec.ID,
		EventID:  b.EventID,
		NetClass: b.NetClass,
		Duration: time.Duration(b.DurationS) * time.Second,
		Node:     b.Node,
		Self:     self,
	}, true
}

// ValidLiftID reports whether id is accepted as a record ID of class lifts.
func ValidLiftID(id string) bool {
	_, err := contract.DecodeIncidentLift(&contract.Record{
		Class:   contract.ClassLifts,
		ID:      id,
		Expires: "-",
		Data:    base64.StdEncoding.EncodeToString([]byte(`{"node":""}`)),
	})
	return err == nil
}

// LiftExpires returns the expiry timestamp for a lift created at at.
func LiftExpires(at time.Time) time.Time {
	return at.Add(LiftKeep)
}

// RecordLiftExpires returns the lift record's expiry, or now+LiftKeep if the
// record carries no expiry.
func RecordLiftExpires(rec *contract.Record, now time.Time) time.Time {
	if rec != nil {
		if until, ok := rec.ExpiresAt(); ok {
			return until
		}
	}
	return now.Add(LiftKeep)
}

// HashedBlocks returns the incident IDs of non-expired incident_blocks records
// at now, along with the earliest expiry time among them (zero if none).
func HashedBlocks(recs []*contract.Record, selfOrigin string, now time.Time) (incidents []string, ends time.Time) {
	for _, rec := range recs {
		b, ok := DecodeBlockRecord(rec, selfOrigin)
		if !ok || !b.Until.After(now) {
			continue
		}
		if ends.IsZero() || b.Until.Before(ends) {
			ends = b.Until
		}
		incidents = append(incidents, b.Incident)
	}
	return incidents, ends
}
