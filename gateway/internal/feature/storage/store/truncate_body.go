package store

import "encoding/json"

// TruncateBody replaces the client address in a stored CloudEvent.
func TruncateBody(body []byte, short string) []byte {
	var ev map[string]any
	if json.Unmarshal(body, &ev) != nil {
		return body
	}
	data, _ := ev["data"].(map[string]any)
	if data == nil {
		return body
	}
	if c, ok := data["client"].(map[string]any); ok {
		c["ip"] = short
		delete(c, "port")
	}
	delete(data, "session_id")
	b, err := json.Marshal(ev)
	if err != nil {
		return body
	}
	return b
}
