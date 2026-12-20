package app

import (
	"os"
	"sync"
)

// tmpdirClaim is one Session's claim on the process-wide TMPDIR. BodyTemp
// points TMPDIR at the request-body temp dir of its data directory (Coraza
// reads os.TempDir when a WAF is built and for every multipart file).
//
// TMPDIR is process-global, so several Sessions with different data
// directories may be alive at once (the Caddy plugin runs one instance per
// data directory). A stack of claims keeps a cleanup from restoring TMPDIR to
// a directory of another Session that has exited since, or to a value a later
// Session superseded: only the top claim restores TMPDIR when it is released,
// and a claim below the top is simply dropped (TMPDIR still belongs to the
// Session above, and the claim below restores its own baseline when it
// reaches the top).
type tmpdirClaim struct {
	dir     string // the BodyTempDir this Session points TMPDIR at
	prev    string // TMPDIR before this claim set it
	hadPrev bool
}

// tmpdirStack is the stack of active BodyTemp claims (guarded by mu). The
// stack is a process-wide resource, like TMPDIR itself; it is not wired
// through App.
var tmpdirStack struct {
	mu     sync.Mutex
	claims []*tmpdirClaim
}

// pushTmpdirClaim records that a Session about to call app.New with BodyTemp
// on will point TMPDIR at dir. It must run before PrepareBodyTemp (which
// sits in app.New.openStore), while TMPDIR still holds the previous value.
//
// prev is the TMPDIR value the stack restores when its last claim is
// released: the value before the first claim pushed, not the one this claim
// superseded. A later Session prev is the BodyTemp dir of the earlier
// Session, which Cleanup may delete before the last claim is released.
func pushTmpdirClaim(dir string) *tmpdirClaim {
	c := &tmpdirClaim{dir: dir}
	tmpdirStack.mu.Lock()
	defer tmpdirStack.mu.Unlock()
	if len(tmpdirStack.claims) == 0 {
		c.prev, c.hadPrev = os.LookupEnv("TMPDIR")
	} else {
		base := tmpdirStack.claims[0]
		c.prev, c.hadPrev = base.prev, base.hadPrev
	}
	tmpdirStack.claims = append(tmpdirStack.claims, c)
	return c
}

// releaseTmpdirClaim removes c from the stack. Only when c is the top claim
// does it restore TMPDIR: to the directory of the claim below if one is
// still alive, else to the baseline the first claim saw. A claim below the
// top is just dropped; the Session above keeps TMPDIR and restores it when
// it reaches the top.
func releaseTmpdirClaim(c *tmpdirClaim) {
	if c == nil {
		return
	}
	tmpdirStack.mu.Lock()
	defer tmpdirStack.mu.Unlock()
	idx := -1
	for i, x := range tmpdirStack.claims {
		if x == c {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	top := idx == len(tmpdirStack.claims)-1
	tmpdirStack.claims = append(tmpdirStack.claims[:idx], tmpdirStack.claims[idx+1:]...)
	if !top {
		return
	}
	if len(tmpdirStack.claims) > 0 {
		// Another Session still holds TMPDIR: point it back at that claim.
		_ = os.Setenv("TMPDIR", tmpdirStack.claims[len(tmpdirStack.claims)-1].dir)
		return
	}
	if c.hadPrev {
		_ = os.Setenv("TMPDIR", c.prev)
	} else {
		_ = os.Unsetenv("TMPDIR")
	}
}

// releaseTmpDir releases this Session's claim on TMPDIR (BodyTemp sessions
// only).
func (s *Session) releaseTmpDir() {
	if s.tmpClaim == nil {
		return
	}
	releaseTmpdirClaim(s.tmpClaim)
	s.tmpClaim = nil
}
