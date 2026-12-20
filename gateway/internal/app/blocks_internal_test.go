package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The writer of kept behaviour blocks ends with the app's context: on Stop
// (the test harness cancels the context app.New got) the writer returns, so
// the App and its engines are no longer pinned by the goroutine. Without it a
// test binary that builds a dozen apps in one process keeps every App alive
// and the container's held memory meets the memory pressure brake of ADR-0003
// (answer 503 body_busy / request_busy on the following requests).
func TestBlockWriterEndsWithTheAppContext(t *testing.T) {
	dir := t.TempDir()
	yaml := fmt.Sprintf("config_version: 0\nmode: observe\nnode_name: blocks\nupstream: { url: \"http://127.0.0.1:9\" }\nstorage: { path: %q }\nrules:\n  crowdsec: { auto_update: false }\n  local: { dir: %q }\n",
		filepath.Join(dir, "data"), filepath.Join(dir, "rules.d"))
	p := filepath.Join(dir, "schild.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a, err := New(ctx, Options{ConfigPath: p, NoListeners: true})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.blockWriterDone:
		t.Fatal("the block writer ended before the app's context")
	default:
	}
	cancel()
	select {
	case <-a.blockWriterDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the block writer did not end with the app's context")
	}
	// A flush after the writer ended returns instead of waiting for a
	// goroutine that is gone.
	done := make(chan struct{})
	go func() { a.FlushBlocks(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("FlushBlocks waited for a writer that ended")
	}
	_ = a.Store.Close()
}
