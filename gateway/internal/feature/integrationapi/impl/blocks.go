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
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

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

// blockList is the answer of listBlocks.
type blockList struct {
	Items []BlockEntry `json:"items"`
	Max   int          `json:"max"`
}

// ReleaseResult is the answer of releaseBlock.
type ReleaseResult struct {
	Incident string `json:"incident"`
	Released bool   `json:"released"`
}

func (s *IntegrationAPIService) listBlocks(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	session := callerOf(r).session
	out := blockList{Items: []BlockEntry{}, Max: contract.MaxBlocksPerWebsite}
	for _, b := range blocks.BlocksOfWebsite(r.Context(), session.Website) {
		out.Items = append(out.Items, s.toBlockEntry(session, b))
	}
	writeJSON(w, out)
}

func (s *IntegrationAPIService) createBlock(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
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
		writeProblem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if req.IP != "" {
		req.IP = p.Addr().String()
	} else {
		req.CIDR = p.String()
	}
	if req.DurationS < contract.MinBlockDuration || req.DurationS > contract.MaxBlockDuration {
		writeProblem(w, http.StatusBadRequest, "invalid", "duration_s must be between 60 and 2592000 seconds.")
		return
	}
	if !reasonOK(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.countChange(w, r) {
		return
	}
	caller := callerOf(r)
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	blk, err := blocks.AddWebsiteBlock(ctx, behaviour.WebsiteBlock{Website: caller.session.Website, IP: req.IP, CIDR: req.CIDR, Reason: req.Reason,
		TokenID: caller.key.ID, TokenLabel: caller.key.Label, Actor: caller.session.Actor}, time.Duration(req.DurationS)*time.Second)
	if err != nil {
		if errors.Is(err, behaviour.ErrTooManyBlocks) {
			writeProblem(w, http.StatusConflict, contract.CodeBlockCap, "This website already holds the maximum of 50 manual blocks.")
			return
		}
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not store website block.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, s.toBlockEntry(caller.session, blk))
}

func (s *IntegrationAPIService) removeBlock(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		writeProblem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if !s.countChange(w, r) {
		return
	}
	session := callerOf(r).session
	found, own, err := blocks.RemoveWebsiteBlock(r.Context(), session.Website, id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not remove manual block.")
		return
	}
	if !found {
		writeProblem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if !own {
		writeProblem(w, http.StatusConflict, contract.CodeNotOwn, "Only manual blocks set through this API can be removed here.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *IntegrationAPIService) releaseBlock(w http.ResponseWriter, r *http.Request) {
	blocks := s.blocks()
	if blocks == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	incident := strings.ToUpper(strings.TrimSpace(r.PathValue("incident")))
	if len(incident) != 9 || incident[4] != '-' {
		writeProblem(w, http.StatusBadRequest, "invalid", "incident must be a valid incident number (e.g. K7QM-2D4X).")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if !reasonOK(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.countChange(w, r) {
		return
	}
	session := callerOf(r).session
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	found, released, err := blocks.ReleaseIncident(ctx, session.Website, incident)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "Could not release block.")
		return
	}
	if !found {
		writeProblem(w, http.StatusNotFound, "not_found", "No such incident for this website.")
		return
	}
	writeJSON(w, ReleaseResult{Incident: incident, Released: released})
}

// blocks are the blocks of the config that runs, nil in a build without the
// module schild.behaviour.
func (s *IntegrationAPIService) blocks() behaviour.WebsiteBlocks {
	b, _, _ := modules.Find[behaviour.WebsiteBlocks](s.core.Services()) // two are refused with their config
	return b
}

func (s *IntegrationAPIService) toBlockEntry(session *contract.Claims, b behaviour.WebsiteBlock) BlockEntry {
	ipStr := b.IP
	cidrOut := ""
	if ipStr == "" && b.CIDR != "" {
		if p, err := netip.ParsePrefix(b.CIDR); err == nil {
			ipStr = p.Addr().String()
			if session.Addresses == contract.AddressesFull || (p.Addr().Is4() && p.Bits() <= 24) || (p.Addr().Is6() && p.Bits() <= 48) {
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
		Client:    s.clientSeenBy(session, ipStr),
		CIDR:      cidrOut,
		Kind:      "manual",
		Since:     formatTime(b.Since),
		Until:     formatTime(b.Until),
		Reason:    sanitize(b.Reason, contractapi.MaxReason),
		SetBy:     setBy,
		Removable: removable,
	}
}
