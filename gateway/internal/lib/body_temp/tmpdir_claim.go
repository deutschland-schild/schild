package body_temp

import (
	"os"
	"sync"
)

// TmpdirClaim is one Gateway's claim on the process-wide TMPDIR. BodyTemp
// points TMPDIR at the request-body temp dir of its data directory (Coraza
// reads os.TempDir when a WAF is built and for every multipart file).
//
// TMPDIR is process-global, so several gateways with different data
// directories may be alive at once (the Caddy plugin runs one instance per
// data directory). A stack of claims keeps a cleanup from restoring TMPDIR to
// a directory of another Gateway that has exited since, or to a value a later
// Gateway superseded: only the top claim restores TMPDIR when it is released,
// and a claim below the top is simply dropped (TMPDIR still belongs to the
// Gateway above, and the claim below restores its own baseline when it
// reaches the top).
type TmpdirClaim struct {
	dir     string // the Dir this Gateway points TMPDIR at
	prev    string // TMPDIR before this claim set it
	hadPrev bool
}

// tmpdirStack is the stack of active BodyTemp claims (guarded by mu). The
// stack is a process-wide resource, like TMPDIR itself; it is not wired
// through Gateway.
var tmpdirStack struct {
	mu     sync.Mutex
	claims []*TmpdirClaim
}

// ClaimTmpdir records that a Gateway built with BodyTemp on will point TMPDIR at the Dir of
// dataDir. It must run before Prepare, while TMPDIR still holds the previous value.
//
// prev is the TMPDIR value the stack restores when its last claim is
// released: the value before the first claim pushed, not the one this claim
// superseded. A later Gateway prev is the BodyTemp dir of the earlier
// Gateway, which Cleanup may delete before the last claim is released.
func ClaimTmpdir(dataDir string) *TmpdirClaim {
	c := &TmpdirClaim{dir: Dir(dataDir)}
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

// Release removes c from the stack. Only when c is the top claim
// does it restore TMPDIR: to the directory of the claim below if one is
// still alive, else to the baseline the first claim saw. A claim below the
// top is just dropped; the Gateway above keeps TMPDIR and restores it when
// it reaches the top.
func (c *TmpdirClaim) Release() {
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
		// Another Gateway still holds TMPDIR: point it back at that claim.
		_ = os.Setenv("TMPDIR", tmpdirStack.claims[len(tmpdirStack.claims)-1].dir)
		return
	}
	if c.hadPrev {
		_ = os.Setenv("TMPDIR", c.prev)
	} else {
		_ = os.Unsetenv("TMPDIR")
	}
}
