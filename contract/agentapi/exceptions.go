package agentapi

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/contract/schema"
)

// Rule exceptions (D54, D73): an agent takes named rules of repository crs or
// crowdsec off one field of one page of one website. It names these things and
// never writes SecLang, so a token cannot switch the engine off or remove a
// rule for a whole gateway. Local rules get no exception: they are the
// operator's own file. The text comes from websites.RuleExceptionRule.
const (
	// MaxExceptions running on a gateway.
	MaxExceptions = 256
	// MaxExceptionRules one request names. An exception holds the rules of
	// every request for its value (D115), so it may hold more.
	MaxExceptionRules = 16
	// MaxExceptionGrants: the rules of all exceptions of a gateway
	// together, as many as MaxExceptions requests name at most.
	MaxExceptionGrants = MaxExceptions * MaxExceptionRules
	// MaxExceptionBody of a write.
	MaxExceptionBody = 2048
	// ExceptionIDMin..ExceptionIDMax: SecRule ids of the rules a gateway
	// generates for its exceptions. A gateway numbers them on its own
	// (RuleException.RuleNumber); the number is no identity (D115). Keep operator
	// rules outside this range.
	ExceptionIDMin = 1900000
	ExceptionIDMax = 1999999
	// CRS detection rules, as waf.Analyze counts them.
	exceptionRuleMin = 910000
	exceptionRuleMax = 948999
	// Base ids of crowdsec rules (contract.HubRuleNumberMin..Max).
	crowdsecRuleMin = 60000000
	crowdsecRuleMax = 99999999
)

// Repositories an exception may name.
const (
	ExceptionCRS      = "crs"
	ExceptionCrowdsec = "crowdsec"
)

// Refusals of createAgentException.
const (
	CodeExceptionCap     = "exception_cap"
	CodeUnknownRule      = "unknown_rule"
	CodeWebsiteNoHosts   = "website_without_hosts"
	CodeExceptionRefused = "exception_refused"
	// CodeNotSupported: repository local, whose rules are the operator's file.
	CodeNotSupported = "not_supported"
)

// ExceptionRequest is the body of createAgentException.
type ExceptionRequest struct {
	Website    string   `json:"website"`
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"` // crs | crowdsec
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
}

// ExceptionRemoveRequest is the body of removeAgentException. Rules (D86)
// takes only those out, and the exception stays for the others.
type ExceptionRemoveRequest struct {
	Reason string   `json:"reason"`
	Rules  []string `json:"rules,omitempty"`
}

// ValidRuleList checks the rules of ExceptionRemoveRequest: absent, or 1 to
// MaxExceptionRules rule ids, each once.
func ValidRuleList(ids []string) bool {
	if ids == nil {
		return true
	}
	if len(ids) == 0 || len(ids) > MaxExceptionRules {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !ruleIDRe.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// Who set an exception (D84): an agent with its token, or the operator in the
// dashboard, where token_id and token_label are empty.
const (
	SetByAgent     = "agent"
	SetByDashboard = "dashboard"
	// SetByIntegration: set through the integration API (MVP-35). TokenID
	// is the id of the portal key, TokenLabel its label.
	SetByIntegration = "integration"
)

// ExceptionKey is the id of a rule exception (D115), the key of what it
// holds for: SHA-256, in
// lower-case hex, over what the exception holds for: the website, the path,
// the target and the repository, each followed by a zero byte. Two spellings
// that the generated rule cannot tell apart give one key: every {name}
// segment of the path counts as {}, and the name of the target counts in
// lower case (the WAF compares names without case). The rules are no part of
// it: they are what the exception holds, and they change.
func ExceptionKey(website, path, target, repository string) string {
	coll, name, _ := strings.Cut(target, ":")
	h := sha256.New()
	for _, part := range []string{website, exceptionPlaceholderRe.ReplaceAllString(path, "{}"), coll + ":" + strings.ToLower(name), repository} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

var (
	exceptionPlaceholderRe = regexp.MustCompile(`\{[a-z0-9_]{1,32}\}`)
	exceptionKeyRe         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidExceptionKey reports whether s has the shape of an ExceptionKey.
func ValidExceptionKey(s string) bool { return exceptionKeyRe.MatchString(s) }

// ExceptionGrant is one rule of one exception, with who took it off and
// why (D115). A gateway stores its exceptions as a list of grants, and a
// group shares each grant as an entry of its own, so two gateways that set
// rules for the same value at the same moment both keep theirs.
type ExceptionGrant struct {
	// Key is the id of the exception the grant belongs to (ExceptionKey).
	Key        string   `json:"exception"`
	Rule       string   `json:"rule"`
	Website    string   `json:"website"`
	Hosts      []string `json:"hosts"`
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Reason     string   `json:"reason"`
	SetBy      string   `json:"set_by"` // agent | dashboard | integration
	TokenID    string   `json:"token_id"`
	TokenLabel string   `json:"token_label"`
	Created    string   `json:"created"`
}

var grantCreatedRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// ValidGrant reports whether g is a grant a gateway stores or takes from
// its group: the scope and the rule have the shape of a request, the key is
// the one of the scope, and the time is UTC in whole seconds.
func ValidGrant(g ExceptionGrant) bool {
	req := ExceptionRequest{Website: g.Website, Path: g.Path, Target: g.Target, Repository: g.Repository, Rules: []string{g.Rule}}
	if !ValidException(req) || len(g.Hosts) == 0 || !grantCreatedRe.MatchString(g.Created) {
		return false
	}
	if g.SetBy != SetByAgent && g.SetBy != SetByDashboard && g.SetBy != SetByIntegration {
		return false
	}
	return g.Key == ExceptionKey(g.Website, g.Path, g.Target, g.Repository)
}

// GrantEntryKey is the key of a grant as an entry of the shared thing
// rule_exceptions_v3 (cluster.md section 5): the JSON list of the id of its
// exception and its rule.
func GrantEntryKey(key, rule string) string {
	b, _ := json.Marshal([]string{key, rule})
	return string(b)
}

// older orders grants by the time they were set, then by their rule.
func older(a, b ExceptionGrant) int {
	return cmp.Or(cmp.Compare(a.Created, b.Created), cmp.Compare(a.Rule, b.Rule))
}

// RuleException is one running exception: the grants of one key, read
// together (ExceptionsOf).
type RuleException struct {
	// Key is the id of the exception (ExceptionKey): it addresses the
	// exception in every API, on every gateway of a group.
	Key string `json:"id"`
	// RuleNumber is the SecRule id of the rule the answering gateway generated
	// for it. Each gateway numbers on its own: the number differs between
	// the gateways of a group and says nothing on another one.
	RuleNumber int      `json:"rule_number"`
	Website    string   `json:"website"`
	Hosts      []string `json:"hosts"`
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
	SetBy      string   `json:"set_by"` // agent | dashboard | integration
	TokenID    string   `json:"token_id"`
	TokenLabel string   `json:"token_label"`
	Created    string   `json:"created"`
	// Grants names for every rule who took it off, why and when, the
	// oldest first. Reason, SetBy, TokenID, TokenLabel and Created above
	// are those of the first.
	Grants []RuleGrant `json:"grants"`
}

// RuleGrant is one rule of a RuleException with its author.
type RuleGrant struct {
	Rule       string `json:"rule"`
	Reason     string `json:"reason"`
	SetBy      string `json:"set_by"`
	TokenID    string `json:"token_id"`
	TokenLabel string `json:"token_label"`
	Created    string `json:"created"`
}

// ExceptionsOf reads grants as exceptions, one per key, the oldest first
// (then by key). An exception holds the rules of its grants, sorted. Its
// reason, author, token and time are those of its oldest grant, so they
// stay while that rule stays; website, path and target are written as that
// grant wrote them. Its hosts are those of its newest grant. Grants lists
// every rule with its own reason and author, the oldest first. A grant that
// comes twice counts once, the older one. RuleNumber stays 0: the gateway
// sets it.
func ExceptionsOf(grants []ExceptionGrant) []RuleException {
	byKey := map[string][]ExceptionGrant{}
	for _, g := range grants {
		byKey[g.Key] = append(byKey[g.Key], g)
	}
	out := make([]RuleException, 0, len(byKey))
	for key, gs := range byKey {
		slices.SortStableFunc(gs, older)
		first, last := gs[0], gs[len(gs)-1]
		x := RuleException{Key: key, Website: first.Website, Hosts: slices.Clone(last.Hosts), Path: first.Path, Target: first.Target, Repository: first.Repository,
			Reason: first.Reason, SetBy: first.SetBy, TokenID: first.TokenID, TokenLabel: first.TokenLabel, Created: first.Created}
		if x.Hosts == nil {
			x.Hosts = []string{}
		}
		for _, g := range gs {
			if !slices.Contains(x.Rules, g.Rule) {
				x.Rules = append(x.Rules, g.Rule)
				x.Grants = append(x.Grants, RuleGrant{Rule: g.Rule, Reason: g.Reason, SetBy: g.SetBy, TokenID: g.TokenID, TokenLabel: g.TokenLabel, Created: g.Created})
			}
		}
		slices.Sort(x.Rules)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b RuleException) int {
		return cmp.Or(cmp.Compare(a.Created, b.Created), cmp.Compare(a.Key, b.Key))
	})
	return out
}

// SchemaRuleException is the input schema of the rule-exception vectors.
const SchemaRuleException = "rule-exception"

// RunExceptionVector parses and validates a rule-exception vector input and
// returns what its op names: id (the id of a scope) or view (grants read
// as exceptions).
func RunExceptionVector(raw []byte) (any, error) {
	if len(raw) > MaxExceptionInputBytes {
		return nil, contract.Errf(contract.CodeOversize, "%d bytes > %d", len(raw), MaxExceptionInputBytes)
	}
	v, err := jsonx.ParseObject(raw)
	if err != nil {
		return nil, contract.Errf(contract.CodeMalformed, "%v", err)
	}
	if err := schema.Validate(schema.RuleException, v); err != nil {
		return nil, err
	}
	var in struct {
		Op         string           `json:"op"`
		Website    string           `json:"website"`
		Path       string           `json:"path"`
		Target     string           `json:"target"`
		Repository string           `json:"repository"`
		Grants     []ExceptionGrant `json:"grants"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, contract.Errf(contract.CodeSchema, "%v", err)
	}
	if in.Op == "id" {
		// Any rule of the repository makes the request complete.
		rule := map[string]string{ExceptionCRS: "942100", ExceptionCrowdsec: "60000000"}[in.Repository]
		if !ValidException(ExceptionRequest{Website: in.Website, Path: in.Path, Target: in.Target, Repository: in.Repository, Rules: []string{rule}}) {
			return nil, contract.Errf(contract.CodeSchema, "no scope of a rule exception")
		}
		return map[string]any{"id": ExceptionKey(in.Website, in.Path, in.Target, in.Repository)}, nil
	}
	seen := map[string]bool{}
	for _, g := range in.Grants {
		k := GrantEntryKey(g.Key, g.Rule)
		if !ValidGrant(g) {
			return nil, contract.Errf(contract.CodeSchema, "grant %s: no grant of a rule exception", k)
		}
		if seen[k] {
			return nil, contract.Errf(contract.CodeSchema, "grant %s comes twice", k)
		}
		seen[k] = true
	}
	return map[string]any{"items": ExceptionsOf(in.Grants)}, nil
}

// MaxExceptionInputBytes bounds a rule-exception vector input.
const MaxExceptionInputBytes = 1 << 20

// ExceptionList is the answer of listAgentExceptions.
type ExceptionList struct {
	Items []RuleException `json:"items"`
	Max   int             `json:"max"`
}

var (
	exceptionPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/{}-]{0,255}$`)
	// exceptionTargetRe: one named value, * stands for one part of a name
	// between dots. A whole collection is no target.
	exceptionTargetRe = regexp.MustCompile(`^(?:ARGS|REQUEST_COOKIES|REQUEST_HEADERS):[A-Za-z0-9_.*\[\]-]{1,160}$`)
	exceptionNameRe   = regexp.MustCompile(`:.*[A-Za-z0-9_-]`)
)

// ValidException checks the shape of a request for repository crs or
// crowdsec; the caller refuses local with CodeNotSupported first. The reason
// has its own check.
func ValidException(r ExceptionRequest) bool {
	if r.Website == "" || !exceptionPathRe.MatchString(r.Path) || !exceptionTargetRe.MatchString(r.Target) {
		return false
	}
	if !exceptionNameRe.MatchString(r.Target) {
		return false // nothing but wildcards names every value
	}
	if len(r.Rules) == 0 || len(r.Rules) > MaxExceptionRules {
		return false
	}
	seen := map[string]bool{}
	for _, id := range r.Rules {
		if !ExceptionRuleID(r.Repository, id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

var ruleIDRe = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

// ExceptionRuleID reports whether an exception of repository may name rule
// id: a CRS detection rule, or the base id of a crowdsec rule.
func ExceptionRuleID(repository, id string) bool {
	if !ruleIDRe.MatchString(id) {
		return false
	}
	n, _ := strconv.Atoi(id)
	switch repository {
	case ExceptionCRS:
		return n >= exceptionRuleMin && n <= exceptionRuleMax
	case ExceptionCrowdsec:
		return n >= crowdsecRuleMin && n <= crowdsecRuleMax
	}
	return false
}
