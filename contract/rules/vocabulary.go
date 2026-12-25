package rules

// Origin says where a rule comes from.
type Origin struct{ word }

var (
	OriginRelease  = Origin{word{"release"}}  // ships with the image
	OriginUpdate   = Origin{word{"update"}}   // received while the gateway runs
	OriginOperator = Origin{word{"operator"}} // the operator's own file
)

// Origins is the vocabulary, in the order of the API enum.
var Origins = []Origin{OriginRelease, OriginUpdate, OriginOperator}

func ParseOrigin(text string) (Origin, error) { return parseWord("origin of a rule", text, Origins) }

// Status of a rule.
type Status struct{ word }

var (
	StatusActive   = Status{word{"active"}}
	StatusSettling = Status{word{"settling"}} // an update waits for settling_s
	StatusDisabled = Status{word{"disabled"}}
)

// Statuses is the vocabulary, in the order of the API enum.
var Statuses = []Status{StatusActive, StatusSettling, StatusDisabled}

func ParseStatus(text string) (Status, error) { return parseWord("status of a rule", text, Statuses) }

// Effect is what a rule or a repository does right now, and a block an agent asks for.
type Effect struct{ word }

var (
	EffectOff        = Effect{word{"off"}}
	EffectDetect     = Effect{word{"detect"}}
	EffectWouldBlock = Effect{word{"would_block"}}
	EffectBlock      = Effect{word{"block"}}
)

// Limit says why an effect is lower than what the rule would do.
type Limit struct{ word }

var (
	LimitGatewayObserve   = Limit{word{"gateway_observe"}} // the test profile: nothing blocks
	LimitRepositoryDetect = Limit{word{"repository_detect"}}
	LimitSettling         = Limit{word{"settling"}}
)

// Verdict is what a matched rule does to one request.
type Verdict struct{ word }

var (
	VerdictNone       = Verdict{word{"none"}}        // the rule does nothing here
	VerdictWouldBlock = Verdict{word{"would_block"}} // the rule would block; its switch (Erkennen), a settling update, the test profile or an allowlist entry holds it back
	VerdictBlock      = Verdict{word{"block"}}
	VerdictExcepted   = Verdict{word{"excepted"}} // the rule would block, an unblock excepts this client
)
