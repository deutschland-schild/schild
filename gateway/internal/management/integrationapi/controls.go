package integrationapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

func withReason(ctx context.Context, reason string) context.Context {
	if reason == "" {
		return ctx
	}
	if o, ok := auditlog.OriginOf(ctx); ok {
		o.Reason = reason
		return auditlog.WithOrigin(ctx, o)
	}
	return ctx
}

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

// AllowlistEntryRecord is the app-level record for website-scoped own IPs.
type AllowlistEntryRecord struct {
	ID        string
	IP        string
	CIDR      string
	Host      string
	Label     string
	Level     string
	Expires   string
	SetBy     string
	CreatedAt time.Time
}

// AllowlistDeps are website-scoped own IPs, implemented by the app.
type AllowlistDeps struct {
	List   func(ctx context.Context, website string) []AllowlistEntryRecord
	Create func(ctx context.Context, website, ip, cidr, host, label, expires, keyID, keyLabel, actor string) (AllowlistEntryRecord, error)
	Remove func(ctx context.Context, website, id string) (found, own bool, err error)
	// CapErr reports whether err is the per-website allowlist cap.
	IsCap func(err error) bool
}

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

func toAllowlistEntry(r AllowlistEntryRecord) AllowlistEntry {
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
		Level:     allowlist.NoBlock,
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
		p, err := behaviour.ParseWebsitePrefix(req.IP, req.CIDR)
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

// BlockDeps are website-scoped manual blocks and automatic block releases.
type BlockDeps struct {
	List    func(ctx context.Context, website string) []behaviour.WebsiteBlock
	Create  func(ctx context.Context, website, ip, cidr, reason string, dur time.Duration, keyID, keyLabel, actor string) (behaviour.WebsiteBlock, error)
	Remove  func(ctx context.Context, website, id string) (found, own bool, err error)
	Release func(ctx context.Context, website, incident, reason string) (found, released bool, err error)
	IsCap   func(err error) bool
}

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

func (s *Server) toBlockEntry(c *contract.Claims, b behaviour.WebsiteBlock) BlockEntry {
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
	p, err := behaviour.ParseWebsitePrefix(req.IP, req.CIDR)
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
	ctx := withReason(r.Context(), req.Reason)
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
	ctx := withReason(r.Context(), req.Reason)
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

// -------------------------------------------------- access & maintenance

// AccessDeps are per-website access protection and maintenance mode,
// implemented by the app.
type AccessDeps struct {
	Get            func(website string) (*accesslock.Entry, *accesslock.Maintenance)
	SetAccess      func(ctx context.Context, website string, p access.Protection, password *string, removePassword bool, user string) (*accesslock.Entry, error)
	RemoveAccess   func(ctx context.Context, website, user string) (bool, error)
	SetMaintenance func(ctx context.Context, website string, on bool, message, user string) (*accesslock.Maintenance, error)
}

// AccessProtection is the public view of access protection (never holds passwords).
type AccessProtection struct {
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths"`
	Except      []string `json:"except"`
	Password    bool     `json:"password"`
	Addresses   []string `json:"addresses"`
	OwnNetworks bool     `json:"own_networks"`
	Message     string   `json:"message"`
}

// MaintenanceState is the maintenance switch of the website.
type MaintenanceState struct {
	Enabled bool   `json:"enabled"`
	Message string `json:"message"`
}

// AccessState is the answer of getAccess and setAccess.
type AccessState struct {
	Protection  *AccessProtection `json:"protection"`
	Maintenance MaintenanceState  `json:"maintenance"`
}

func toAccessState(e *accesslock.Entry, m *accesslock.Maintenance) AccessState {
	out := AccessState{}
	if e != nil {
		paths := e.Protection.Paths
		if paths == nil {
			paths = []string{}
		}
		except := e.Protection.Except
		if except == nil {
			except = []string{}
		}
		addrs := e.Protection.Addresses
		if addrs == nil {
			addrs = []string{}
		}
		out.Protection = &AccessProtection{
			Scope:       e.Protection.Scope,
			Paths:       paths,
			Except:      except,
			Password:    e.Protection.Password,
			Addresses:   addrs,
			OwnNetworks: e.Protection.OwnNetworks,
			Message:     text(e.Protection.Message, 300),
		}
	}
	if m != nil {
		out.Maintenance = MaintenanceState{Enabled: true, Message: text(m.Message, 300)}
	}
	return out
}

func (s *Server) getAccess(w http.ResponseWriter, r *http.Request) {
	if s.Access == nil {
		Problem(w, http.StatusNotFound, "not_found", "Access protection is not available on this gateway.")
		return
	}
	c := callerOf(r).session
	e, m := s.Access.Get(c.Website)
	writeJSON(w, toAccessState(e, m))
}

func (s *Server) setAccess(w http.ResponseWriter, r *http.Request) {
	if s.Access == nil {
		Problem(w, http.StatusNotFound, "not_found", "Access protection is not available on this gateway.")
		return
	}
	var req struct {
		Scope          string   `json:"scope"`
		Paths          []string `json:"paths"`
		Except         []string `json:"except"`
		Password       *string  `json:"password"`
		RemovePassword bool     `json:"remove_password"`
		Addresses      []string `json:"addresses"`
		OwnNetworks    bool     `json:"own_networks"`
		Message        string   `json:"message"`
		Reason         string   `json:"reason"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !reasonOK(req.Reason) {
		Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	ctx := r.Context()
	if req.Reason != "" {
		ctx = withReason(ctx, req.Reason)
	}
	p := access.Protection{
		Website:     c.Website,
		Scope:       req.Scope,
		Paths:       req.Paths,
		Except:      req.Except,
		Addresses:   req.Addresses,
		OwnNetworks: req.OwnNetworks,
		Message:     req.Message,
	}
	e, err := s.Access.SetAccess(ctx, c.Website, p, req.Password, req.RemovePassword, c.Actor)
	if err != nil {
		var fe *access.FieldError
		if errors.As(err, &fe) {
			Problem(w, http.StatusBadRequest, "invalid", fe.Error())
			return
		}
		Problem(w, http.StatusInternalServerError, "internal", "Could not update access protection.")
		return
	}
	_, m := s.Access.Get(c.Website)
	writeJSON(w, toAccessState(e, m))
}

func (s *Server) removeAccess(w http.ResponseWriter, r *http.Request) {
	if s.Access == nil {
		Problem(w, http.StatusNotFound, "not_found", "Access protection is not available on this gateway.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	if _, err := s.Access.RemoveAccess(r.Context(), c.Website, c.Actor); err != nil {
		Problem(w, http.StatusInternalServerError, "internal", "Could not remove access protection.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) setMaintenance(w http.ResponseWriter, r *http.Request) {
	if s.Access == nil {
		Problem(w, http.StatusNotFound, "not_found", "Maintenance mode is not available on this gateway.")
		return
	}
	var req struct {
		Enabled bool   `json:"enabled"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !reasonOK(req.Reason) {
		Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !s.budget(w, r) {
		return
	}
	c := callerOf(r).session
	ctx := r.Context()
	if req.Reason != "" {
		ctx = withReason(ctx, req.Reason)
	}
	m, err := s.Access.SetMaintenance(ctx, c.Website, req.Enabled, req.Message, c.Actor)
	if err != nil {
		var fe *access.FieldError
		if errors.As(err, &fe) {
			Problem(w, http.StatusBadRequest, "invalid", fe.Error())
			return
		}
		Problem(w, http.StatusInternalServerError, "internal", "Could not update maintenance mode.")
		return
	}
	if m == nil {
		writeJSON(w, MaintenanceState{Enabled: false})
		return
	}
	writeJSON(w, MaintenanceState{Enabled: true, Message: text(m.Message, 300)})
}
