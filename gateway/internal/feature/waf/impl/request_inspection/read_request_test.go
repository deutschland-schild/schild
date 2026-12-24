package request_inspection

import (
	"strings"
	"testing"
)

// A body the reader cannot finish counts as text whole.
func TestMultipartUnreadableCountsAsText(t *testing.T) {
	const ct = "multipart/form-data; boundary=b"
	body := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n" + strings.Repeat("x", 1000)
	if got := multipartText(ct, strings.NewReader(body), int64(len(body))); got != int64(len(body)) {
		t.Fatalf("text %d of %d", got, len(body))
	}
}
