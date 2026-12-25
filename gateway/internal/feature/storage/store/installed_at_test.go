package store

import (
	"context"
	"testing"
	"time"
)

// TestAReadErrorIsNoFirstStart: when the time of the first start cannot be read, the noted one
// stays.
func TestAReadErrorIsNoFirstStart(t *testing.T) {
	s := open(t)
	before := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	if err := s.NoteFirstStart(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	unreadable, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.NoteFirstStart(unreadable, time.Now()); err == nil {
		t.Error("the read error is not told")
	}
	if err := s.NoteFirstStart(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if at := s.InstalledAt(t.Context()); !at.Equal(before) {
		t.Errorf("installed at %v, want %v", at, before)
	}
}
