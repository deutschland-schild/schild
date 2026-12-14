//go:build !release

package main

import (
	"fmt"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// D115: the identity of a rule exception is the key of what it holds for,
// and a gateway stores an exception as one grant per rule.
func genRuleException(g *gen) {
	const c = "rule-exception"
	ctx := vectors.Context{}
	type M = map[string]any
	ok := func(name, desc string, in M) {
		res, err := agentapi.RunExceptionVector(mustJSON(in))
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.addResult(c, name, true, "", desc, ctx, mustJSON(in), in, res)
	}
	bad := func(name, desc string, in M) {
		if _, err := agentapi.RunExceptionVector(mustJSON(in)); contract.CodeOf(err) != contract.CodeSchema {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.add(c, name, false, contract.CodeSchema, desc, ctx, mustJSON(in), in)
	}
	key := func(website, path, target, repository string) M {
		return M{"op": "id", "website": website, "path": path, "target": target, "repository": repository}
	}
	ok("id-field", "The id of one field of one page of one website.", key("shop.example", "/checkout", "ARGS:note", "crs"))
	ok("id-other-website", "Another website, another id.", key("blog.example", "/checkout", "ARGS:note", "crs"))
	ok("id-other-path", "Another path, another id.", key("shop.example", "/checkout/", "ARGS:note", "crs"))
	ok("id-other-repository", "The same field for the rules of another repository is another exception.", key("shop.example", "/checkout", "ARGS:note", "crowdsec"))
	ok("id-target-case", "The name of a target counts in lower case: this is the id of ARGS:note.", key("shop.example", "/checkout", "ARGS:Note", "crs"))
	ok("id-other-collection", "A cookie of the same name is another value.", key("shop.example", "/checkout", "REQUEST_COOKIES:note", "crs"))
	ok("id-template", "A path with a changing segment.", key("shop.example", "/orders/{id}/note", "ARGS:json.items.*.text", "crs"))
	ok("id-template-other-name", "The name of a segment says nothing to the rule: this is the id of /orders/{id}/note.", key("shop.example", "/orders/{order}/note", "ARGS:json.items.*.text", "crs"))
	ok("id-path-case", "A path counts as written.", key("shop.example", "/Checkout", "ARGS:note", "crs"))
	bad("id-no-website", "A website is named.", key("", "/checkout", "ARGS:note", "crs"))
	bad("id-relative-path", "A path starts with a slash.", key("shop.example", "checkout", "ARGS:note", "crs"))
	bad("id-path-space", "No space in a path.", key("shop.example", "/check out", "ARGS:note", "crs"))
	bad("id-whole-collection", "A whole collection is no target.", key("shop.example", "/checkout", "ARGS", "crs"))
	bad("id-only-wildcards", "Nothing but wildcards names every value.", key("shop.example", "/checkout", "ARGS:*.*", "crs"))
	bad("id-collection-lower", "The collection is written in capitals.", key("shop.example", "/checkout", "args:note", "crs"))
	bad("id-local", "Local rules get no exception.", key("shop.example", "/checkout", "ARGS:note", "local"))
	bad("id-unknown-field", "A field the op does not have.", M{"op": "id", "website": "shop.example", "path": "/checkout", "target": "ARGS:note", "repository": "crs", "rules": []string{"942100"}})

	grant := func(website, path, target, repository, rule, by, created string, set M) M {
		x := M{"exception": agentapi.ExceptionKey(website, path, target, repository), "rule": rule, "website": website, "hosts": []string{website, "www." + website},
			"path": path, "target": target, "repository": repository, "reason": "Order notes hold free text", "set_by": by,
			"token_id": "", "token_label": "", "created": created}
		if by != agentapi.SetByDashboard {
			x["token_id"], x["token_label"] = "tok_000000000001", "Local agent"
		}
		for k, v := range set {
			x[k] = v
		}
		return x
	}
	view := func(grants ...M) M {
		if grants == nil {
			grants = []M{}
		}
		return M{"op": "view", "grants": grants}
	}
	const t1, t2, t3 = "2026-12-14T10:00:00Z", "2026-12-14T10:00:01Z", "2026-12-14T11:30:00Z"
	note := func(rule, by, created string, set M) M {
		return grant("shop.example", "/checkout", "ARGS:note", "crs", rule, by, created, set)
	}
	ok("view-none", "No grant, no exception.", view())
	ok("view-one", "One grant is an exception with one rule.", view(note("942100", agentapi.SetByDashboard, t1, nil)))
	ok("view-one-request", "The rules of one request are one exception, sorted.", view(note("942100", agentapi.SetByAgent, t1, nil), note("941100", agentapi.SetByAgent, t1, nil)))
	ok("view-two-requests", "Two requests for one field are one exception with the rules of both. Reason, author and time are those of the older.",
		view(note("942100", agentapi.SetByAgent, t2, M{"reason": "second"}), note("941100", agentapi.SetByDashboard, t1, M{"reason": "first"})))
	ok("view-same-second", "Two requests of the same second: the lowest rule names reason and author.",
		view(note("942100", agentapi.SetByDashboard, t1, M{"reason": "by hand"}), note("941100", agentapi.SetByAgent, t1, M{"reason": "by agent"})))
	ok("view-two-fields", "Two fields are two exceptions, the oldest first.",
		view(grant("shop.example", "/search", "ARGS:q", "crs", "941100", agentapi.SetByDashboard, t3, nil), note("942100", agentapi.SetByDashboard, t1, nil)))
	ok("view-same-time-two-fields", "Two exceptions of the same second stand in the order of their ids.",
		view(grant("shop.example", "/search", "ARGS:q", "crs", "941100", agentapi.SetByDashboard, t1, nil), note("942100", agentapi.SetByDashboard, t1, nil)))
	ok("view-newest-hosts", "The hosts are those of the newest grant.",
		view(note("941100", agentapi.SetByDashboard, t1, nil), note("942100", agentapi.SetByDashboard, t3, M{"hosts": []string{"shop.example", "store.example"}})))
	ok("view-spelling", "Two spellings of one target are one exception, written as the older grant wrote it.",
		view(grant("shop.example", "/checkout", "ARGS:Note", "crs", "941100", agentapi.SetByDashboard, t1, nil), note("942100", agentapi.SetByDashboard, t2, nil)))
	ok("view-crowdsec", "An exception for a crowdsec rule names its base id.",
		view(grant("shop.example", "/search", "ARGS:q", "crowdsec", "62846312", agentapi.SetByAgent, t1, nil)))
	ok("view-integration", "A portal set the second rule: the exception reads as the operator's, the older grant.",
		view(note("941100", agentapi.SetByDashboard, t1, nil), note("942100", agentapi.SetByIntegration, t2, M{"token_id": "pk_000000000001", "token_label": "Portal"})))
	bad("view-id-of-another-scope", "A grant names the id of its own scope.",
		view(note("942100", agentapi.SetByDashboard, t1, M{"exception": agentapi.ExceptionKey("shop.example", "/search", "ARGS:q", "crs")})))
	bad("view-id-not-hex", "An id is 64 lower-case hex digits.", view(note("942100", agentapi.SetByDashboard, t1, M{"exception": "1900000"})))
	bad("view-grant-twice", "A rule of an exception comes once.", view(note("942100", agentapi.SetByDashboard, t1, nil), note("942100", agentapi.SetByAgent, t2, nil)))
	bad("view-rule-of-another-repository", "A rule of the repository it names.", view(note("62846312", agentapi.SetByDashboard, t1, nil)))
	bad("view-rule-number", "A rule is an id as text.", view(note("942100", agentapi.SetByDashboard, t1, M{"rule": 942100})))
	bad("view-no-hosts", "An exception holds for the hosts of a website.", view(note("942100", agentapi.SetByDashboard, t1, M{"hosts": []string{}})))
	bad("view-unknown-author", "set_by is agent, dashboard or integration.", view(note("942100", "operator", t1, nil)))
	bad("view-time-with-offset", "The time is UTC in whole seconds.", view(note("942100", agentapi.SetByDashboard, "2026-12-14T11:00:00+01:00", nil)))
	bad("view-time-with-fraction", "No fraction of a second.", view(note("942100", agentapi.SetByDashboard, "2026-12-14T10:00:00.5Z", nil)))
	bad("view-numeric-id", "A grant carries no number: the number of the generated rule stays on its gateway.", view(note("942100", agentapi.SetByDashboard, t1, M{"id": 1900000})))
	bad("view-no-op", "An op is named.", M{"grants": []M{}})
}

// D115: the events of a rule exception name its key.
func genEventsRuleExceptionKey(g *gen) {
	key := agentapi.ExceptionKey("app.example.org", "/livewire/update", "ARGS:json.components.*.updates.body", "crs")
	data := func(set m, drop ...string) m {
		x := m{"id": 1900000, "exception_id": key, "website": "app.example.org", "path": "/livewire/update", "target": "ARGS:json.components.*.updates.body", "repository": "crs", "rules": []string{"933180"},
			"actor": "dashboard", "reason": "math text is blocked"}
		for k, v := range set {
			x[k] = v
		}
		for _, k := range drop {
			delete(x, k)
		}
		return x
	}
	add := func(valid bool, name, desc, typ string, d m) {
		var code contract.Code
		if !valid {
			code = contract.CodeSchema
		}
		x := cloudEvent(typ, name, d)
		g.add("events", name, valid, code, desc, vectors.Context{}, mustJSON(x), x)
	}
	add(true, "rule-exception-set-id", "D115: the event names the id of the exception (exception_id); id is the number of the rule on the gateway that wrote the event.", "schild.rule.exception_set.v1", data(nil))
	add(true, "rule-exception-removed-id", "D115: a removal names it too.", "schild.rule.exception_removed.v1", data(m{"reason": ""}))
	add(false, "rule-exception-id-number", "D115: exception_id is text.", "schild.rule.exception_set.v1", data(m{"exception_id": 1900000}))
	add(false, "rule-exception-id-short", "D115: exception_id is 64 lower-case hex digits.", "schild.rule.exception_set.v1", data(m{"exception_id": key[:32]}))
}
