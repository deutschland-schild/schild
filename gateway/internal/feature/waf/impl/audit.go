package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
)

// ruleSetOf is what the rule_repository actions record of the rules a
// repository runs.
func (s *WAFState) ruleSetOf(id string) map[string]any {
	v, err := s.Repository(id)
	if err != nil {
		return nil
	}
	return v.AuditState()
}

// auditRulesLoaded writes rule_repository.sync for rules the gateway loaded
// without a call: an update of the crowdsec rules in the background
// (system:hub_update) or rules.d after SIGHUP (system:sighup). load loads
// them; no entry when the rules that run are the same afterwards.
func (s *WAFState) auditRulesLoaded(ctx context.Context, repository, operation string, load func()) {
	before := s.ruleSetOf(repository)
	mark := s.ruleSetMark(repository)
	load()
	after := s.ruleSetOf(repository)
	if s.core.Audit == nil || (reflect.DeepEqual(before, after) && mark == s.ruleSetMark(repository)) {
		return
	}
	if err := s.core.Audit.Write(ctx, auditlog.Entry{Action: "rule_repository.sync", Operation: operation, Actor: auditlog.System(), Subject: repository,
		Before: before, After: after}); err != nil {
		s.core.Log.Error("audit log: loaded rules are not recorded; they run", "repository", repository, "err", err)
	}
}

// ruleSetMark names the set of rules a repository runs, so a new set with
// as many rules as the one before still counts as another one.
func (s *WAFState) ruleSetMark(repository string) string {
	v, err := s.Repository(repository)
	if err != nil {
		return ""
	}
	switch {
	case repository == rules.RepoLocal:
		h := sha256.Sum256([]byte(s.LocalText()))
		return hex.EncodeToString(h[:8])
	case v.Crowdsec != nil:
		return v.Crowdsec.SetSource + "/" + v.Crowdsec.IndexSHA256 + "/" + v.Crowdsec.HubCommit
	}
	return ""
}
