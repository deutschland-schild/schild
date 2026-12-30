package internal

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// caddyBlock is a JSON object of Caddy's config. Whoever knows a field takes it out, and what is
// left at the end is hidden. A field of another shape than expected stays, so it is hidden too.
type caddyBlock map[string]json.RawMessage

// take reads a field and takes it out. The zero value when there is none of this shape.
func (b caddyBlock) take[T any](name string) (value T) {
	raw, ok := b[name]
	if !ok {
		return value
	}
	if json.Unmarshal(raw, &value) != nil {
		var none T
		return none
	}
	delete(b, name)
	return value
}

func (b caddyBlock) takeText(name string) string { return b.take[string](name) }

func (b caddyBlock) takeWords(name string) []string { return b.take[[]string](name) }

func (b caddyBlock) takeBlock(name string) caddyBlock { return b.take[caddyBlock](name) }

func (b caddyBlock) takeBlocks(name string) []caddyBlock { return b.take[[]caddyBlock](name) }

// takeNumber also takes a text of digits, as a status can be. A placeholder stays in the block.
func (b caddyBlock) takeNumber(name string) string {
	if n := b.take[json.Number](name); n != "" {
		return n.String()
	}
	return ""
}

// takeDuration takes nanoseconds or a text such as 5m0s: Caddy has both.
func (b caddyBlock) takeDuration(name string) string {
	if n := b.take[int64](name); n != 0 {
		return duration_settings.Text(time.Duration(n))
	}
	text := b.take[string](name)
	if d, err := time.ParseDuration(text); err == nil && d != 0 {
		return duration_settings.Text(d)
	}
	if text != "" {
		b[name] = asJSON(text)
	}
	return ""
}

// putBack puts back what is left of an inner block, so that it is hidden with the rest.
func (b caddyBlock) putBack(name string, inner caddyBlock) {
	if len(inner) > 0 {
		b[name] = inner.json()
	}
}

func (b caddyBlock) json() json.RawMessage { return asJSON(b) }

// asJSON is a value that came out of JSON.
func asJSON[T string | caddyBlock | []caddyBlock](value T) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(strconv.Quote(err.Error()))
	}
	return raw
}
