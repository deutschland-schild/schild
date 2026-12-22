package impl

import (
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// ------------------------------------------------------ exception suggestion

// ExceptionSuggestion is the answer of suggestException (GET /events/{event}/exception).
type ExceptionSuggestion struct {
	EventID  string   `json:"event_id"`
	Path     string   `json:"path"`
	Rules    []string `json:"rules"`
	Targets  []string `json:"targets,omitempty"`
	Eligible bool     `json:"eligible"`
	Reason   string   `json:"reason,omitempty"`
}

func (s *Server) suggestException(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	row := s.ownEvent(r.Context(), c, r.PathValue("event"))
	if row == nil {
		Problem(w, http.StatusNotFound, "not_found", "No such event for this website.")
		return
	}
	ev := s.event(c, row, true)
	out := ExceptionSuggestion{
		EventID: ev.ID,
		Path:    ev.Path,
		Rules:   []string{},
	}
	hasLocal := false
	hasNonCRS := false
	seenRule := map[string]bool{}
	for _, m := range ev.Matches {
		rid := strings.TrimSpace(m.ID)
		if rid == "" {
			continue
		}
		switch {
		case m.Exception == "yes" && strings.HasPrefix(rid, "9") && len(rid) == 6:
			if !seenRule[rid] && len(out.Rules) < 16 {
				seenRule[rid] = true
				out.Rules = append(out.Rules, rid)
			}
		case m.Repository == "local" || strings.HasPrefix(rid, "local:") || strings.HasPrefix(rid, "100"):
			hasLocal = true
		default:
			hasNonCRS = true
		}
	}
	switch {
	case len(out.Rules) > 0:
		out.Eligible = true
		// Events record the match location, not the named parameter; portals
		// pass the suggested rules + path and let the user name the field.
		out.Reason = "no_named_field"
	case hasLocal:
		out.Reason = "local_rule"
	case hasNonCRS || len(ev.Matches) == 0:
		out.Reason = "not_crs"
	}
	writeJSON(w, out)
}

// ---------------------------------------------------------------- allowlist

// AllowlistEntry is one own IP entry in the Integration API.
type AllowlistEntry struct {
	ID        string `json:"id"`
	IP        string `json:"ip,omitempty"`
	CIDR      string `json:"cidr,omitempty"`
	Host      string `json:"host,omitempty"`
	Label     string `json:"label"`
	Level     string `json:"level"`
	Expires   string `json:"expires"`
	SetBy     string `json:"set_by"`
	Removable bool   `json:"removable"`
	Created   string `json:"created"`
}

// AllowlistList is the answer of listAllowlist.
type AllowlistList struct {
	Items []AllowlistEntry `json:"items"`
	Max   int              `json:"max"`
}

var dyndnsHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func toAllowlistEntry(r modules.AllowlistEntryRecord) AllowlistEntry {
	setBy := "operator"
	removable := false
	if r.SetBy == contractapi.SetByIntegration {
		setBy, removable = "portal", true
	}
	return AllowlistEntry{
		ID:        r.ID,
		IP:        r.IP,
		CIDR:      r.CIDR,
		Host:      text(r.Host, 253),
		Label:     text(r.Label, contract.MaxAllowlistLabel),
		Level:     AllowlistLevelNoBlock,
		Expires:   r.Expires,
		SetBy:     setBy,
		Removable: removable,
		Created:   ts(r.CreatedAt),
	}
}

func (s *Server) listAllowlist(w http.ResponseWriter, r *http.Request) {
	if s.Allowlist == nil {
		Problem(w, http.StatusNotFound, "not_found", "Own IPs are not available on this gateway.")
		return
	}
	c := callerOf(r).session
	out := AllowlistList{Items: []AllowlistEntry{}, Max: contract.MaxAllowlistPerWebsite}
	for _, e := range s.Allowlist.List(r.Context(), c.Website) {
		out.Items = append(out.Items, toAllowlistEntry(e))
	}
	writeJSON(w, out)
}

func (s *Server) createAllowlistEntry(w http.ResponseWriter, r *http.Request) {
	if s.Allowlist == nil {
		Problem(w, http.StatusNotFound, "not_found", "Own IPs are not available on this gateway.")
		return
	}
	var req struct {
		IP      string `json:"ip"`
		CIDR    string `json:"cidr"`
		Host    string `json:"host"`
		Label   string `json:"label"`
		Expires string `json:"expires"`
	}
	if !readBody(w, r, &req) {
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	req.CIDR = strings.TrimSpace(req.CIDR)
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	req.Label = strings.TrimSpace(req.Label)
	req.Expires = strings.TrimSpace(req.Expires)

	nTargets := 0
	if req.IP != "" {
		nTargets++
	}
	if req.CIDR != "" {
		nTargets++
	}
	if req.Host != "" {
		nTargets++
	}
	if nTargets != 1 {
		Problem(w, http.StatusBadRequest, "invalid", "Give exactly one of ip, cidr or host.")
		return
	}
	if req.Host != "" {
		if len(req.Host) > 253 || !dyndnsHostRe.MatchString(req.Host) {
			Problem(w, http.StatusBadRequest, "invalid", "host must be a valid DNS hostname.")
			return
		}
	} else {
		p, err := ParseWebsitePrefix(req.IP, req.CIDR)
		if err != nil {
			Problem(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		if req.IP != "" {
			req.IP = p.Addr().String()
		} else {
			req.CIDR = p.String()
		}
	}
	if req.Label == "" || len(req.Label) > contract.MaxAllowlistLabel || contractapi.Sanitize(req.Label, contract.MaxAllowlistLabel) != req.Label {
		Problem(w, http.StatusBadRequest, "invalid", "label must be 1 to 100 bytes without control characters.")
		return
	}
	if req.Expires != "" && req.Expires != "never" {
		t, err := time.Parse(time.RFC3339, req.Expires)
		if err != nil || !t.After(s.now()) {
			Problem(w, http.StatusBadRequest, "invalid", "expires must be 'never' or an RFC 3339 timestamp in the future.")
			return
		}
		req.Expires = t.UTC().Format(time.RFC3339)
	} else {
		req.Expires = "never"
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r)
	rec, err := s.Allowlist.Create(r.Context(), c.session.Website, req.IP, req.CIDR, req.Host, req.Label, req.Expires, c.key.ID, c.key.Label, c.session.Actor)
	if err != nil {
		if s.Allowlist.IsCap != nil && s.Allowlist.IsCap(err) {
			Problem(w, http.StatusConflict, contract.CodeAllowlistCap, "This website already holds the maximum of 50 own IPs.")
			return
		}
		Problem(w, http.StatusInternalServerError, "internal", "Could not store own IP entry.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, toAllowlistEntry(rec))
}

func (s *Server) removeAllowlistEntry(w http.ResponseWriter, r *http.Request) {
	if s.Allowlist == nil {
		Problem(w, http.StatusNotFound, "not_found", "Own IPs are not available on this gateway.")
		return
	}
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	found, own, err := s.Allowlist.Remove(r.Context(), c.Website, id)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not remove own IP entry.")
		return
	}
	if !found {
		Problem(w, http.StatusNotFound, "not_found", "No such own IP entry for this website.")
		return
	}
	if !own {
		Problem(w, http.StatusConflict, contract.CodeNotOwn, "Only own IP entries set through this API can be removed here.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------------ blocks

// BlockEntry is one active block in the Integration API.
type BlockEntry struct {
	ID         string `json:"id"`
	Incident   string `json:"incident,omitempty"`
	Client     Client `json:"client"`
	CIDR       string `json:"cidr,omitempty"`
	Kind       string `json:"kind"` // manual | automatic
	Since      string `json:"since"`
	Until      string `json:"until"`
	Reason     string `json:"reason"`
	SetBy      string `json:"set_by"` // portal | operator | automatic
	Removable  bool   `json:"removable"`
	Releasable bool   `json:"releasable"`
}

// BlockList is the answer of listBlocks.
type BlockList struct {
	Items []BlockEntry `json:"items"`
	Max   int          `json:"max"`
}

// ReleaseResult is the answer of releaseBlock.
type ReleaseResult struct {
	Incident string `json:"incident"`
	Released bool   `json:"released"`
}

func (s *Server) toBlockEntry(c *contract.Claims, b modules.WebsiteBlock) BlockEntry {
	ipStr := b.IP
	cidrOut := ""
	if ipStr == "" && b.CIDR != "" {
		if p, err := netip.ParsePrefix(b.CIDR); err == nil {
			ipStr = p.Addr().String()
			if c.Addresses == contract.AddressesFull || (p.Addr().Is4() && p.Bits() <= 24) || (p.Addr().Is6() && p.Bits() <= 48) {
				cidrOut = p.Masked().String()
			}
		}
	}
	setBy, removable := "operator", false
	if b.SetBy == contractapi.SetByIntegration {
		setBy, removable = "portal", true
	}
	return BlockEntry{
		ID:        b.ID,
		Client:    s.client(c, ipStr),
		CIDR:      cidrOut,
		Kind:      "manual",
		Since:     ts(b.Since),
		Until:     ts(b.Until),
		Reason:    text(b.Reason, contractapi.MaxReason),
		SetBy:     setBy,
		Removable: removable,
	}
}

func (s *Server) listBlocks(w http.ResponseWriter, r *http.Request) {
	if s.Blocks == nil {
		Problem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	c := callerOf(r).session
	out := BlockList{Items: []BlockEntry{}, Max: contract.MaxBlocksPerWebsite}
	for _, b := range s.Blocks.List(r.Context(), c.Website) {
		out.Items = append(out.Items, s.toBlockEntry(c, b))
	}
	writeJSON(w, out)
}

func (s *Server) createBlock(w http.ResponseWriter, r *http.Request) {
	if s.Blocks == nil {
		Problem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	var req struct {
		IP        string `json:"ip"`
		CIDR      string `json:"cidr"`
		DurationS int    `json:"duration_s"`
		Reason    string `json:"reason"`
	}
	if !readBody(w, r, &req) {
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	req.CIDR = strings.TrimSpace(req.CIDR)
	p, err := ParseWebsitePrefix(req.IP, req.CIDR)
	if err != nil {
		Problem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if req.IP != "" {
		req.IP = p.Addr().String()
	} else {
		req.CIDR = p.String()
	}
	if req.DurationS < contract.MinBlockDuration || req.DurationS > contract.MaxBlockDuration {
		Problem(w, http.StatusBadRequest, "invalid", "duration_s must be between 60 and 2592000 seconds.")
		return
	}
	if !reasonOK(req.Reason) {
		Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r)
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	blk, err := s.Blocks.Create(ctx, c.session.Website, req.IP, req.CIDR, req.Reason, time.Duration(req.DurationS)*time.Second, c.key.ID, c.key.Label, c.session.Actor)
	if err != nil {
		if s.Blocks.IsCap != nil && s.Blocks.IsCap(err) {
			Problem(w, http.StatusConflict, contract.CodeBlockCap, "This website already holds the maximum of 50 manual blocks.")
			return
		}
		Problem(w, http.StatusInternalServerError, "internal", "Could not store website block.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, s.toBlockEntry(c.session, blk))
}

func (s *Server) removeBlock(w http.ResponseWriter, r *http.Request) {
	if s.Blocks == nil {
		Problem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		Problem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	found, own, err := s.Blocks.Remove(r.Context(), c.Website, id)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not remove manual block.")
		return
	}
	if !found {
		Problem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if !own {
		Problem(w, http.StatusConflict, contract.CodeNotOwn, "Only manual blocks set through this API can be removed here.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) releaseBlock(w http.ResponseWriter, r *http.Request) {
	if s.Blocks == nil {
		Problem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	incident := strings.ToUpper(strings.TrimSpace(r.PathValue("incident")))
	if len(incident) != 9 || incident[4] != '-' {
		Problem(w, http.StatusBadRequest, "invalid", "incident must be a valid incident number (e.g. K7QM-2D4X).")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if !reasonOK(req.Reason) {
		Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	found, released, err := s.Blocks.Release(ctx, c.Website, incident, req.Reason)
	if err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not release block.")
		return
	}
	if !found {
		Problem(w, http.StatusNotFound, "not_found", "No such incident for this website.")
		return
	}
	writeJSON(w, ReleaseResult{Incident: incident, Released: released})
}
