package sink

// ExportRecord is one event or one request. NATS gets it as this JSON, OTLP as
// attributes of a log record.
type ExportRecord struct {
	Time         string   `json:"time"`
	TimeUnixNano int64    `json:"-"`
	Node         string   `json:"node"`
	Stream       string   `json:"stream"`
	Site         string   `json:"site,omitempty"`
	Type         string   `json:"type"`
	ID           string   `json:"id,omitempty"`
	IP           string   `json:"ip,omitempty"`
	Country      string   `json:"country,omitempty"`
	ASN          uint32   `json:"asn,omitempty"`
	Method       string   `json:"method,omitempty"`
	Host         string   `json:"host,omitempty"`
	Path         string   `json:"path,omitempty"`
	Status       int      `json:"status,omitempty"`
	Score        int      `json:"score,omitempty"`
	Outcome      string   `json:"outcome,omitempty"`
	Rules        []string `json:"rules,omitempty"`
	Incident     string   `json:"incident,omitempty"`
	UA           string   `json:"ua,omitempty"`
	BytesOut     uint32   `json:"bytes_out,omitempty"`
	Summary      string   `json:"summary,omitempty"`
}

// The values of ExportRecord.Stream.
const (
	StreamEvent   = "event"
	StreamRequest = "request"
)
