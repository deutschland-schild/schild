package group_blocks

import (
	"encoding/base64"
	"net/netip"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// keyOf returns the client key of addr (IPv4 /32 or IPv6 /64) and its prefix
// length.
func keyOf(addr netip.Addr) (Key, int) {
	k := behaviour.BlockKey(addr)
	return k, max(k.Bits(), 0)
}

// parseClientKey parses the client key of a block record (IPv4 address or the
// first address of an IPv6 /64) and checks that it matches bits.
func parseClientKey(s string, bits int) (Key, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Key{}, false
	}
	k, b := keyOf(a)
	return k, k.IsValid() && b == bits && k.Addr() == a.Unmap()
}

// isExcepted reports whether an operator exception covers the block source for
// key at now. A manual dashboard block decided by this node itself runs even
// under an exception.
func isExcepted(key Key, source decisions.Source, own bool, hasException func(addr netip.Addr, source decisions.Source, now time.Time) bool, now time.Time) bool {
	if hasException == nil || (own && source == decisions.Dashboard) {
		return false
	}
	addr := key.Addr()
	return hasException(addr, decisions.AnyBehaviour, now) || hasException(addr, source, now)
}

// decodeBlockRecord decodes an incident_blocks cluster record into a Block.
func decodeBlockRecord(rec *contract.Record, selfOrigin string) (*Block, bool) {
	if rec == nil || rec.Class != contract.ClassIncidentBlocks {
		return nil, false
	}
	b, err := contract.DecodeIncidentBlock(rec)
	if err != nil {
		return nil, false
	}
	key, ok := parseClientKey(b.Client, b.Bits)
	until, err := time.Parse(time.RFC3339, b.Until)
	since, err2 := time.Parse(time.RFC3339, b.Since)
	if !ok || err != nil || err2 != nil {
		return nil, false
	}
	self := rec.Origin == selfOrigin
	return &Block{
		Key:      key,
		Bits:     b.Bits,
		Source:   b.Source,
		Since:    since,
		Until:    until,
		Level:    b.Level,
		Incident: decisions.IncidentOfRecord(rec.ID),
		EventID:  b.EventID,
		NetClass: b.NetClass,
		Duration: time.Duration(b.DurationS) * time.Second,
		Node:     b.Node,
		Self:     self,
	}, true
}

// ValidLiftID reports whether incident is accepted as a record ID of class lifts.
func ValidLiftID(incident decisions.Incident) bool {
	_, err := contract.DecodeIncidentLift(&contract.Record{
		Class:   contract.ClassLifts,
		ID:      incident.String(),
		Expires: "-",
		Data:    base64.StdEncoding.EncodeToString([]byte(`{"node":""}`)),
	})
	return err == nil
}

// LiftExpires returns the expiry timestamp for a lift created at at.
func LiftExpires(at time.Time) time.Time {
	return at.Add(liftKeep)
}

// recordLiftExpires returns the lift record's expiry, or now+liftKeep if the
// record carries no expiry.
func recordLiftExpires(rec *contract.Record, now time.Time) time.Time {
	if rec != nil {
		if until, ok := rec.ExpiresAt(); ok {
			return until
		}
	}
	return now.Add(liftKeep)
}

// HashedBlocks returns the incident IDs of non-expired incident_blocks records
// at now, along with the earliest expiry time among them (zero if none).
func HashedBlocks(recs []*contract.Record, selfOrigin string, now time.Time) (incidents []decisions.Incident, ends time.Time) {
	for _, rec := range recs {
		b, ok := decodeBlockRecord(rec, selfOrigin)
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
