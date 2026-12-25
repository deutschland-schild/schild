package impl

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// BlockEntry is one active block in the Integration API.
type BlockEntry struct {
	ID         string                `json:"id"`
	Incident   decisions.Incident    `json:"incident,omitzero"`
	Client     integrationapi.Client `json:"client"`
	CIDR       string                `json:"cidr,omitempty"`
	Kind       string                `json:"kind"` // manual | automatic
	Since      string                `json:"since"`
	Until      string                `json:"until"`
	Reason     string                `json:"reason"`
	SetBy      string                `json:"set_by"` // portal | operator | automatic
	Removable  bool                  `json:"removable"`
	Releasable bool                  `json:"releasable"`
}

// blockList is the answer of listBlocks.
type blockList struct {
	Items []BlockEntry `json:"items"`
	Max   int          `json:"max"`
}

func (s *BlockedAddressesService) IntegrationEndpoints() []integrationapi.Endpoint {
	return []integrationapi.Endpoint{
		{Method: "GET", Path: "/blocks", Operation: "listBlocks", AnyOf: []string{contract.CapBlocksWrite, contract.CapBlocksRelease}, Handler: s.listBlocks},
		{Method: "POST", Path: "/blocks", Operation: "createBlock", Capability: contract.CapBlocksWrite, Change: "block.set", Handler: s.createBlock},
		{Method: "DELETE", Path: "/blocks/{id}", Operation: "removeBlock", Capability: contract.CapBlocksWrite, Change: "block.lift", Handler: s.removeBlock},
	}
}

func (s *BlockedAddressesService) listBlocks(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	out := blockList{Items: []BlockEntry{}, Max: contract.MaxBlocksPerWebsite}
	for _, b := range s.BlockedFor(r.Context(), c.Website) {
		out.Items = append(out.Items, blockEntryOf(c, b))
	}
	integrationapi.WriteJSON(w, out)
}

func (s *BlockedAddressesService) createBlock(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	var req struct {
		IP        string `json:"ip"`
		CIDR      string `json:"cidr"`
		DurationS int    `json:"duration_s"`
		Reason    string `json:"reason"`
	}
	if !integrationapi.ReadBody(w, r, &req) {
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	req.CIDR = strings.TrimSpace(req.CIDR)
	p, err := integrationapi.ParseWebsitePrefix(req.IP, req.CIDR)
	if err != nil {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if req.IP != "" {
		req.IP = p.Addr().String()
	} else {
		req.CIDR = p.String()
	}
	if req.DurationS < contract.MinBlockDuration || req.DurationS > contract.MaxBlockDuration {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "duration_s must be between 60 and 2592000 seconds.")
		return
	}
	if !integrationapi.ReasonOK(req.Reason) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	blk, err := s.Block(ctx, blocked_addresses.BlockedAddress{Website: c.Website, IP: req.IP, CIDR: req.CIDR, Reason: req.Reason,
		TokenID: c.KeyID, TokenLabel: c.KeyLabel, Actor: c.Actor}, time.Duration(req.DurationS)*time.Second)
	if err != nil {
		if errors.Is(err, blocked_addresses.ErrTooManyBlocks) {
			integrationapi.Problem(w, http.StatusConflict, contract.CodeBlockCap, "This website already holds the maximum of 50 manual blocks.")
			return
		}
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not store website block.")
		return
	}
	w.WriteHeader(http.StatusCreated)
	integrationapi.WriteJSON(w, blockEntryOf(c, blk))
}

func (s *BlockedAddressesService) removeBlock(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	id := r.PathValue("id")
	if id == "" || len(id) > 64 {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if !c.CountChange() {
		return
	}
	removal, err := s.Unblock(r.Context(), c.Website, id)
	if err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not remove manual block.")
		return
	}
	if removal == contract.NotFound {
		integrationapi.Problem(w, http.StatusNotFound, "not_found", "No such manual block for this website.")
		return
	}
	if removal == contract.NotOwn {
		integrationapi.Problem(w, http.StatusConflict, contract.CodeNotOwn, "Only manual blocks set through this API can be removed here.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func blockEntryOf(c integrationapi.Call, b blocked_addresses.BlockedAddress) BlockEntry {
	ipStr := b.IP
	cidrOut := ""
	if ipStr == "" && b.CIDR != "" {
		if p, err := netip.ParsePrefix(b.CIDR); err == nil {
			ipStr = p.Addr().String()
			if c.FullAddresses || (p.Addr().Is4() && p.Bits() <= 24) || (p.Addr().Is6() && p.Bits() <= 48) {
				cidrOut = p.Masked().String()
			}
		}
	}
	setBy, removable := "operator", false
	if b.SetBy == author.Integration {
		setBy, removable = "portal", true
	}
	return BlockEntry{
		ID:        b.ID,
		Client:    c.SeeClient(ipStr),
		CIDR:      cidrOut,
		Kind:      "manual",
		Since:     timeText(b.Since),
		Until:     timeText(b.Until),
		Reason:    contractapi.Sanitize(b.Reason, contractapi.MaxReason),
		SetBy:     setBy,
		Removable: removable,
	}
}

func timeText(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
