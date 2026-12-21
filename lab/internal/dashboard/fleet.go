package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/deutschland-schild/schild/lab/internal/fleet"
)

func (s *Server) requireFleet(w http.ResponseWriter) *fleet.Manager {
	if s.d.Fleet == nil {
		problem(w, http.StatusServiceUnavailable, "fleet_unavailable", "fleet zone is not enabled", nil)
		return nil
	}
	return s.d.Fleet
}

func actorName(r *http.Request) string {
	if sess := sessionOf(r); sess != nil && sess.user != "" {
		return sess.user
	}
	return ""
}

// Dedicated request types so clients can never spoof server-managed fields (M8).
type fleetGroupReq struct {
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	BlockPropagation string `json:"block_propagation,omitempty"`
	RuleRollout      string `json:"rule_rollout,omitempty"`
}

type fleetGatewayReq struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Token    string `json:"token,omitempty"`
	GroupID  string `json:"group_id,omitempty"`
}

type fleetBlockReq struct {
	IP        string `json:"ip"`
	NetClass  string `json:"net_class,omitempty"`
	GroupID   string `json:"group_id,omitempty"`
	GatewayID string `json:"gateway_id,omitempty"`
	DurationS int    `json:"duration_s"`
	Reason    string `json:"reason"`
}

type fleetRuleReq struct {
	Name    string `json:"name"`
	GroupID string `json:"group_id"`
	Action  string `json:"action"`
	SecLang string `json:"seclang"`
}

func (s *Server) fleetOverview(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	ov, err := fm.Overview()
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) fleetListEvents(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	q := r.URL.Query()
	minScore, _ := strconv.Atoi(q.Get("min_score"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	items := fm.Events.Query(fleet.EventFilter{
		GroupID:   q.Get("group_id"),
		GatewayID: q.Get("gateway_id"),
		Site:      q.Get("site"),
		Outcome:   q.Get("outcome"),
		MinScore:  minScore,
		Query:     q.Get("q"),
		Limit:     limit,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items":        items,
		"total":        fm.Events.Count(),
		"live_streams": fm.Metrics.LiveStreamCount(),
	})
}

func (s *Server) fleetListGroups(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	items, err := fm.Store.ListGroups()
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) fleetSaveGroup(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	var req fleetGroupReq
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	mustExist := id != ""
	g, err := fm.SaveGroup(fleet.Group{
		ID:               id,
		Name:             req.Name,
		Description:      req.Description,
		BlockPropagation: req.BlockPropagation,
		RuleRollout:      req.RuleRollout,
	}, mustExist)
	if errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "group not found", nil)
		return
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) fleetDeleteGroup(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	id := r.PathValue("id")
	if id == "default" {
		problem(w, http.StatusConflict, "conflict", "cannot delete the default group", nil)
		return
	}
	err := fm.Store.DeleteGroup(id)
	switch {
	case errors.Is(err, fleet.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "group not found", nil)
		return
	case errors.Is(err, fleet.ErrConflict):
		problem(w, http.StatusConflict, "conflict", "group still has attached gateways", nil)
		return
	case err != nil:
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fleetListGateways(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	items, err := fm.Store.ListGateways()
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	pub := make([]fleet.Gateway, 0, len(items))
	for _, g := range items {
		pub = append(pub, g.Public())
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": pub})
}

func (s *Server) fleetSaveGateway(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	var req fleetGatewayReq
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	mustExist := id != ""
	g, err := fm.SaveGateway(fleet.Gateway{
		ID:       id,
		Name:     req.Name,
		Endpoint: req.Endpoint,
		Token:    req.Token,
		GroupID:  req.GroupID,
	}, mustExist)
	if errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "gateway not found", nil)
		return
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) fleetDeleteGateway(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	if err := fm.Store.DeleteGateway(r.PathValue("id")); errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "gateway not found", nil)
		return
	} else if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	fm.NotifyGatewaysChanged()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fleetSyncGateway(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	if err := fm.SyncGateway(r.Context(), r.PathValue("id")); errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "gateway not found", nil)
		return
	} else if err != nil {
		problem(w, http.StatusBadGateway, "sync_failed", "gateway sync failed", nil)
		return
	}
	gw, err := fm.Store.GetGateway(r.PathValue("id"))
	if errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "gateway not found", nil)
		return
	}
	writeJSON(w, http.StatusOK, gw.Public())
}

func (s *Server) fleetListBlocks(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	items, err := fm.Store.ListBlocks(s.d.Now().UTC())
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) fleetCreateBlock(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	var req fleetBlockReq
	if !decode(w, r, &req) {
		return
	}
	blk, err := fm.RolloutBlock(r.Context(), fleet.RolloutBlockRequest{
		IP:        req.IP,
		NetClass:  req.NetClass,
		GroupID:   req.GroupID,
		GatewayID: req.GatewayID,
		CreatedBy: actorName(r),
		DurationS: req.DurationS,
		Reason:    req.Reason,
	})
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, blk)
}

func (s *Server) fleetLiftBlock(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	// M4: allow an empty body, but fail cleanly on malformed JSON without lifting.
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		problem(w, http.StatusBadRequest, "invalid", "request body: "+err.Error(), nil)
		return
	}
	if err := fm.LiftBlock(r.Context(), r.PathValue("id"), req.Reason); errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "block not found", nil)
		return
	} else if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fleetListRules(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	items, ver, err := fm.Store.ListRules()
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "version": ver})
}

func (s *Server) fleetCreateRule(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	var req fleetRuleReq
	if !decode(w, r, &req) {
		return
	}
	rule, err := fm.CreateRule(req.Name, req.GroupID, req.Action, req.SecLang)
	if errors.Is(err, fleet.ErrConflict) {
		problem(w, http.StatusConflict, "conflict", "a fleet rule with that id already exists", nil)
		return
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) fleetDeleteRule(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	if err := fm.Store.DeleteRule(r.PathValue("id")); errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "rule not found", nil)
		return
	} else if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fleetListInbox(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	items, err := fm.Store.ListInbox()
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) fleetApproveInbox(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	blk, err := fm.ApproveInbox(r.Context(), r.PathValue("id"), actorName(r))
	if errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "inbox item not found", nil)
		return
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, blk)
}

func (s *Server) fleetDismissInbox(w http.ResponseWriter, r *http.Request) {
	fm := s.requireFleet(w)
	if fm == nil {
		return
	}
	if err := fm.Store.DeleteInbox(r.PathValue("id")); errors.Is(err, fleet.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", "inbox item not found", nil)
		return
	} else if err != nil {
		problem(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
