package impl

import (
	"errors"
	"net/http"
	"net/netip"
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

// blocks are the blocks of the config that runs, nil in a build without the
// module schild.behaviour.
func (s *Server) blocks() modules.WebsiteBlocks {
	b, _, _ := modules.Find[modules.WebsiteBlocks](s.core) // two are refused with their config
	return b
}

func (s *Server) listBlocks(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
		Problem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	c := callerOf(r).session
	out := BlockList{Items: []BlockEntry{}, Max: contract.MaxBlocksPerWebsite}
	for _, b := range blocks.BlocksOfWebsite(r.Context(), c.Website) {
		out.Items = append(out.Items, s.toBlockEntry(c, b))
	}
	writeJSON(w, out)
}

func (s *Server) createBlock(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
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
	p, err := integrationapi.ParseWebsitePrefix(req.IP, req.CIDR)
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
	blk, err := blocks.AddWebsiteBlock(ctx, modules.WebsiteBlock{Website: c.session.Website, IP: req.IP, CIDR: req.CIDR, Reason: req.Reason,
		TokenID: c.key.ID, TokenLabel: c.key.Label, Actor: c.session.Actor}, time.Duration(req.DurationS)*time.Second)
	if err != nil {
		if errors.Is(err, modules.ErrTooManyBlocks) {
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
	blocks := s.blocks()
	if blocks == nil {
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
	found, own, err := blocks.RemoveWebsiteBlock(r.Context(), c.Website, id)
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
	blocks := s.blocks()
	if blocks == nil {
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
	found, released, err := blocks.ReleaseIncident(ctx, c.Website, incident)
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
