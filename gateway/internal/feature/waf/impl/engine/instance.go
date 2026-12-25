package engine

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// Instance is a compiled set of rules. It never changes.
type Instance struct {
	WAF           coraza.WAF
	Config        Config
	Hub           map[int]*waf.HubRule // by SecRule id of every group
	LocalBlocking map[int]bool         // local rule ids with deny/block/drop
	// LocalException: local rule ids that are exceptions, not findings
	// (LocalRuleKind.Exception).
	LocalException map[int]bool
	LocalMsg       map[int]string
	BuiltAt        time.Time
	BuildTime      time.Duration
	Gen            uint64
	cancels        *cancelRegistry
}

// Config is what an Instance is compiled from.
type Config struct {
	CRS              bool
	ParanoiaLevel    int
	AnomalyThreshold int
	BodyLimit        int64 // hard limit, enforced by the gate; Coraza gets limit+1
	ArgsLimit        int
	LocalRules       string // operator SecLang (not restricted to the subset)
	Exceptions       string // rule exceptions set by agents (ADR-0006), SecLang we rendered
	Livewire         bool   // built-in exception for /livewire/update (FEAT-02)
	Hub              []waf.HubRule
	// CRSRemove and LocalRemove are disabled rules of crs and local (ADR-0004):
	// SecRuleRemoveById after the rules of their repository.
	CRSRemove   []int
	LocalRemove []int
}

// The ids of the rules in directives, and the ranges of others.
const (
	internalBodyError      = 200002 // REQBODY_ERROR: body could not be parsed
	internalMultipartError = 200003 // MULTIPART_STRICT_ERROR
	internalArgsLimitGet   = 200004 // ARGUMENTS_LIMIT_REACHED in phase 1 (query, path)
	internalArgsLimitPost  = 200005 // ARGUMENTS_LIMIT_REACHED in phase 2 (urlencoded or JSON body)
	internalURIParseError  = 200009 // URI_PARSE_ERROR
	internalLivewire       = 200010 // built-in Livewire exception (FEAT-02)
	// NetworkMin..NetworkMax stays reserved for the Schild network (FEAT-17):
	// no rule of this gateway may use it.
	NetworkMin = 7700000
	NetworkMax = 7799999
	crsMin     = 900000
	crsMax     = 999999
)

var lastGeneration atomic.Uint64

// Build compiles an instance.
func Build(cfg Config) (*Instance, error) {
	start := time.Now()
	inst := &Instance{Config: cfg, Hub: map[int]*waf.HubRule{}, LocalBlocking: map[int]bool{}, LocalException: map[int]bool{}, LocalMsg: map[int]string{}}
	if err := checkEngineSettings(cfg.LocalRules + "\n" + cfg.Exceptions); err != nil {
		return nil, fmt.Errorf("waf: %w", err)
	}
	for id, k := range LocalRuleKinds(cfg.LocalRules + "\n" + cfg.Exceptions) {
		if id >= NetworkMin && id <= NetworkMax {
			return nil, fmt.Errorf("waf: local rule id %d is in the range reserved for the Schild network", id)
		}
		inst.LocalBlocking[id] = k.Blocking
		if k.Exception {
			inst.LocalException[id] = true
		}
	}
	for i := range cfg.Hub {
		r := &cfg.Hub[i]
		for g := range r.Groups {
			id := r.BaseID + g
			if id < contract.HubRuleIDMin || id > contract.HubRuleIDMax {
				return nil, fmt.Errorf("waf: hub rule %s has id %d outside %d..%d", r.Name, id, contract.HubRuleIDMin, contract.HubRuleIDMax)
			}
			if _, dup := inst.Hub[id]; dup {
				return nil, fmt.Errorf("waf: duplicate hub SecRule id %d", id)
			}
			if _, dup := inst.LocalBlocking[id]; dup {
				return nil, fmt.Errorf("waf: hub rule %s uses the id %d of a local rule", r.Name, id)
			}
			inst.Hub[id] = r
		}
	}
	inst.cancels = &cancelRegistry{}
	wc := coraza.NewWAFConfig().WithDebugLogger(cancelLogger{inner: debuglog.Noop(), registry: inst.cancels}).WithDirectives(cfg.directives())
	if cfg.CRS {
		wc = wc.WithRootFS(coreruleset.FS)
	}
	w, err := coraza.NewWAF(wc)
	if err != nil {
		return nil, fmt.Errorf("waf: %w", err)
	}
	inst.WAF = w
	inst.BuiltAt = time.Now()
	inst.BuildTime = time.Since(start)
	inst.Gen = lastGeneration.Add(1)
	return inst, nil
}

// CheckHub compiles hub rules alone, without the CRS: the check of a set or a
// single rule before it goes near a running instance.
func CheckHub(rs []waf.HubRule) error {
	var b strings.Builder
	b.WriteString("SecRuleEngine DetectionOnly\n")
	for _, r := range rs {
		for _, g := range r.Groups {
			b.WriteString(g)
			b.WriteString("\n")
		}
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDebugLogger(debuglog.Noop()).WithDirectives(b.String()))
	if err != nil {
		return fmt.Errorf("waf: %w", err)
	}
	if c, ok := w.(experimental.WAFCloser); ok {
		_ = c.Close()
	}
	return nil
}

// Close releases the instance's entries in Coraza's pattern cache. The
// instance stays usable; closing twice is harmless.
func (inst *Instance) Close() {
	if c, ok := inst.WAF.(experimental.WAFCloser); ok {
		_ = c.Close()
	}
}

// directives is all that Coraza gets of a config, as SecLang.
func (cfg Config) directives() string {
	var b strings.Builder
	limit := cfg.BodyLimit
	if limit <= 0 {
		limit = 13107200
	}
	args := cfg.ArgsLimit
	if args <= 0 {
		args = 1000
	}
	// The body limit of Coraza stays above the gate limit (ADR-0003): the gate ends
	// a body at limit+1 bytes with an error, and Coraza's io.CopyN only returns
	// that error while it still wants more bytes. At limit+1 the copy looks
	// finished, and Coraza runs phase 2 itself on the partial body, without a
	// slot, a budget or a cancel.
	// Rules 200002-200009 follow coraza.conf-recommended (v3.8.1). Since
	// Coraza 3.8 arguments beyond SecArgumentsLimit (query, urlencoded and
	// JSON bodies) are dropped and only ARGUMENTS_LIMIT_REACHED is set, so
	// 200004/200005 are required: without them the tail of a long JSON
	// array would never be inspected. The gate maps them to too_many_args.
	// Responses are not inspected: the gate runs phases 1 and 2 only, so the
	// CRS response rules (RESPONSE-95x, data leakage) never match.
	fmt.Fprintf(&b, `SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyNoFilesLimit %d
SecRequestBodyInMemoryLimit 131072
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecArgumentsLimit %d
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/[a-z0-9.-]+[+]xml" "id:200007,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/[a-z0-9.-]+[+]json" "id:200006,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation',severity:2"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200004,phase:1,t:none,log,deny,status:400,msg:'Argument limit reached (query or path)',severity:2"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005,phase:2,t:none,log,deny,status:400,msg:'Argument limit reached (request body)',severity:2"
SecRule URI_PARSE_ERROR "@eq 1" "id:200009,phase:1,t:none,log,deny,status:400,msg:'Request URI failed to parse',severity:2"
`, limit+2, limit+2, args)
	if cfg.CRS {
		pl := cfg.ParanoiaLevel
		if pl < 1 || pl > 4 {
			pl = 1
		}
		th := cfg.AnomalyThreshold
		if th <= 0 {
			th = 5
		}
		b.WriteString("Include @crs-setup.conf.example\n")
		fmt.Fprintf(&b, "SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d\"\n", pl, pl)
		fmt.Fprintf(&b, "SecAction \"id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4\"\n", th)
		b.WriteString("SecAction \"id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|'\"\n")
		if cfg.Livewire {
			b.WriteString(livewireException)
		}
		b.WriteString("Include @owasp_crs/*.conf\n")
		b.WriteString(removeLine(cfg.CRSRemove))
	}
	if strings.TrimSpace(cfg.LocalRules) != "" {
		b.WriteString(cfg.LocalRules)
		b.WriteString("\n")
		b.WriteString(removeLine(cfg.LocalRemove))
	}
	if cfg.Exceptions != "" {
		b.WriteString(cfg.Exceptions)
		b.WriteString("\n")
	}
	for _, r := range cfg.Hub {
		for _, g := range r.Groups {
			b.WriteString(g)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// livewireException is the rule of FEAT-02. The snapshot is signed by the
// application and holds its state, which a client cannot change without the
// APP_KEY, so CRS skips it. Updates and calls are what a client really sends:
// they keep every rule, a text field needs a local exception for its domain.
var livewireException = fmt.Sprintf(`SecRule REQUEST_FILENAME "@streq /livewire/update" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:/^json\.components\.\d+\.snapshot$/"
`, internalLivewire)

// removeLine renders SecRuleRemoveById for ids ("" for none).
func removeLine(ids []int) string {
	if len(ids) == 0 {
		return ""
	}
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.Itoa(id)
	}
	return "SecRuleRemoveById " + strings.Join(s, " ") + "\n"
}

var _ waf.Instance = (*Instance)(nil)
