package caddymodule

import (
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
)

// Directive is the Caddyfile directive of http.handlers.schild (ADR-0014).
const Directive = "schild"

// DirectiveBefore is the stock directive that `schild` is ordered before.
// "redir" is the first directive of Caddy's default order that answers or
// changes a request (after header, request_body and variables), so schild
// runs before redir, method, rewrite, uri, try_files, basic_auth,
// forward_auth, encode, handle, handle_path, route, respond, reverse_proxy,
// php_fastcgi and file_server, and sees the request as the client sent it.
// Inside an explicit route block the operator decides the position.
const DirectiveBefore = "redir"

func init() {
	httpcaddyfile.RegisterHandlerDirective(Directive, parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder(Directive, httpcaddyfile.Before, DirectiveBefore)
}

// UnmarshalCaddyfile reads the directive in a Caddyfile. Syntax:
//
//	schild
//	schild {
//	    name intranet
//	    label "Intranet der Zentrale"
//	    waf {
//	        crs detect
//	    }
//	}
//	schild off
//
// `schild off` is a handler of its own, see OffHandler.
//
// `name` is the name of the website, whatever the hosts of the site block are.
// Without it the website has the name of the first host.
//
// `label` is what the dashboard shows in place of the name. It can change at any time:
// locks, settings and numbers belong to the name.
//
// `waf` sets the mode of a rule repository (crs, crowdsec, local) for this website: off,
// detect or block. A repository that is left out has the mode of the gateway.
//
// The settings of schild itself stand in the global option schild.
//
// The directive takes no argument but off (a matcher before it is allowed, as
// for every handler directive).
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // directive name
	if d.NextArg() {
		return d.Errf("schild has no argument %q: it is `schild`, a block with options, or `schild off`", d.Val())
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "name":
			if !d.AllArgs(&h.Website) {
				return d.ArgErr()
			}
			if err := websites.CheckName(h.Website); err != nil {
				return d.WrapErr(err)
			}
		case "label":
			if h.Label != "" {
				return d.Err("label is there twice")
			}
			if !d.AllArgs(&h.Label) {
				return d.ArgErr()
			}
			if err := websites.CheckLabel(h.Label); err != nil {
				return d.WrapErr(err)
			}
		case "waf":
			if err := unmarshalWAF(d, &h.WAF); err != nil {
				return err
			}
		default:
			return d.Errf("unrecognized schild option %q: a site block has `name <website>`, `label <text>` and `waf { ... }`. All other settings stand in the global option schild", d.Val())
		}
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	if isOff(h) {
		m := new(OffHandler)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	}
	m := new(Handler)
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	if m.Website != "" && h.IsNamedRoute() {
		return nil, h.Err("`schild { name ... }` names the website of a site block: several of them can use this named route. Write it in the site block")
	}
	if m.Label != "" && h.IsNamedRoute() {
		return nil, h.Err("`schild { label ... }` is for the website of a site block: several of them can use this named route. Write it in the site block")
	}
	if !m.WAF.IsZero() && h.IsNamedRoute() {
		return nil, h.Err("`schild { waf ... }` is for the website of a site block: several of them can use this named route. Write it in the site block")
	}
	return m, nil
}

// unmarshalWAF reads the block `waf`: a line per rule repository, with its mode.
func unmarshalWAF(d *caddyfile.Dispenser, modes *rules.WebsiteEnforcementModes) error {
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		repository, err := rules.ParseRepository(d.Val())
		if err != nil {
			return d.Errf("waf: %q is no rule repository, there are crs, crowdsec and local", d.Val())
		}
		if !modes.EnforcementMode(repository).IsZero() {
			return d.Errf("waf: %s is there twice", repository)
		}
		if !d.NextArg() {
			return d.ArgErr()
		}
		mode, err := rules.ParseEnforcementMode(d.Val())
		if err != nil {
			return d.Errf("waf: %s is off, detect or block, not %q", repository, d.Val())
		}
		if d.NextArg() {
			return d.ArgErr()
		}
		modes.Set(repository, mode)
	}
	if modes.IsZero() {
		return d.Err("waf is empty: name crs, crowdsec or local with a mode")
	}
	return nil
}
