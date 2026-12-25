package registry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The kinds of a decision next to ruleset.DecisionDisabled. A build before ADR-0004 stored them,
// and they mean nothing now.
const (
	decisionApproved = "approved"
	decisionRejected = "rejected"
)

// ruleDecision is one row of rule_decisions.
type ruleDecision struct {
	Repository string
	Rule       string
	Kind       string
	Version    string
	By         author.Kind // dashboard or agent
	TokenID    string
	TokenLabel string
	Note       string
	At         time.Time
}

// storedDecisions are the decisions of people and agents in schild.db (waf_tables).
type storedDecisions struct {
	database *store.Store
}

// all returns every stored decision.
func (s *storedDecisions) all(ctx context.Context) ([]ruleDecision, error) {
	rows, err := s.database.Querier(ctx).QueryContext(ctx, `SELECT repository, rule, kind, version, by, token_id, token_label, note, at FROM rule_decisions ORDER BY repository, rule, kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ruleDecision
	for rows.Next() {
		var d ruleDecision
		var at int64
		if err := rows.Scan(&d.Repository, &d.Rule, &d.Kind, &d.Version, &d.By, &d.TokenID, &d.TokenLabel, &d.Note, &at); err != nil {
			return nil, err
		}
		d.At = time.Unix(at, 0).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}

// asJSON returns one decision as the hook of a change is told it, nil when there is none.
func (s *storedDecisions) asJSON(ctx context.Context, repository, rule, kind string) ([]byte, error) {
	var d ruleDecision
	var at int64
	err := s.database.Querier(ctx).QueryRowContext(ctx, `SELECT repository, rule, kind, version, by, token_id, token_label, note, at FROM rule_decisions WHERE repository = ? AND rule = ? AND kind = ?`,
		repository, rule, kind).Scan(&d.Repository, &d.Rule, &d.Kind, &d.Version, &d.By, &d.TokenID, &d.TokenLabel, &d.Note, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.At = time.Unix(at, 0).UTC()
	return json.Marshal(d)
}

// put stores a decision. An approval or a rejection replaces the
// other one of the same rule: a rule has one record for one version. With a
// hook in ctx (store.OnChange) the write and the hook are one transaction.
func (s *storedDecisions) put(ctx context.Context, d ruleDecision) error {
	return s.database.InTx(ctx, func(ctx context.Context) error {
		hook := store.HookOf(ctx)
		var old []byte
		if hook != nil {
			var err error
			if old, err = s.asJSON(ctx, d.Repository, d.Rule, d.Kind); err != nil {
				return err
			}
		}
		if d.Kind == decisionApproved || d.Kind == decisionRejected {
			if _, err := s.database.Querier(ctx).ExecContext(ctx, `DELETE FROM rule_decisions WHERE repository = ? AND rule = ? AND kind IN (?, ?)`,
				d.Repository, d.Rule, decisionApproved, decisionRejected); err != nil {
				return err
			}
		}
		if _, err := s.database.Querier(ctx).ExecContext(ctx, `INSERT OR REPLACE INTO rule_decisions (repository, rule, kind, version, by, token_id, token_label, note, at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, d.Repository, d.Rule, d.Kind, d.Version, d.By, d.TokenID, d.TokenLabel, d.Note, d.At.Unix()); err != nil {
			return err
		}
		if hook == nil {
			return nil
		}
		now, err := json.Marshal(d)
		if err != nil {
			return err
		}
		return hook(ctx, store.Change{Key: ruleset.RuleDecisionKey(d.Repository, d.Rule, d.Kind), Old: old, New: now})
	})
}

// delete removes one decision; a missing one is no error.
func (s *storedDecisions) delete(ctx context.Context, repository, rule, kind string) error {
	del := func(ctx context.Context) error {
		_, err := s.database.Querier(ctx).ExecContext(ctx, `DELETE FROM rule_decisions WHERE repository = ? AND rule = ? AND kind = ?`, repository, rule, kind)
		return err
	}
	hook := store.HookOf(ctx)
	if hook == nil {
		return del(ctx)
	}
	return s.database.InTx(ctx, func(ctx context.Context) error {
		old, err := s.asJSON(ctx, repository, rule, kind)
		if err != nil {
			return err
		}
		if err := del(ctx); err != nil {
			return err
		}
		if old == nil {
			return nil // nothing was there: no change to tell
		}
		return hook(ctx, store.Change{Key: ruleset.RuleDecisionKey(repository, rule, kind), Old: old})
	})
}
