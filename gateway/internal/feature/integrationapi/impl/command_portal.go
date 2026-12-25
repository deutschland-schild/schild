package impl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// PortalCommand is `schild portal`.
var PortalCommand = command_line.Command{
	Name:  "portal",
	Short: "Manages the portal keys of the integration API",
	Long: `  schild portal add (--website ID ... | --all-websites) --allow CAPABILITY ... --label TEXT [--expires 365d]
                  | list | revoke ID | website ID --website ID (--allow CAPABILITY ... | --default) | prune
      portal keys of the integration API (module integrationapi):
      the backend of a hoster's portal opens sessions for single websites;
      shown once, stored hashed`,
	Run: runPortalCommand,
}

var portalUsage = func() string {
	var b strings.Builder
	b.WriteString(`schild portal add (--website ID ... | --all-websites) --allow CAPABILITY ... --label TEXT [--expires 365d]
                                    create a portal key (shown once): the ceiling of every session it opens
`)
	for _, c := range contract.Capabilities {
		fmt.Fprintf(&b, "  %-17s %s\n", c, contract.CapabilityHelp[c])
	}
	return b.String() + `  No capability is given without being named. --website and --allow may be repeated or hold a comma list.
schild portal list                                                  keys with id, state, websites, rights, expiry, label
schild portal revoke pk_<12 hex>                                    revoke a key at once; every session of it ends
schild portal website pk_<12 hex> --website ID (--allow CAPABILITY ... | --default)
                                    rights of one website of the key in place of its default, fewer or more
schild portal prune                                                 remove revoked and expired keys from the list
schild portal data-from WEBSITE (TIME | now | none)                 the integration API answers nothing of the website before TIME
                                    (RFC 3339): for a host that had another owner before. none removes the bound
Common flags: --config FILE, --data DIR`
}()

// multiFlag collects a flag that may be repeated or hold a comma list.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

// portalWebsiteRe is the shape of a website id (contract/websites).
var portalWebsiteRe = regexp.MustCompile(`^(_any|(_|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(_|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*)$`)

// runPortalCommand manages the portal keys of the integration API on the host
// (ADR-0009). A key is never created or revoked through an API.
func runPortalCommand(args []string) error {
	return runPortal(args, os.Stdout, time.Now)
}

func runPortal(args []string, out io.Writer, now func() time.Time) error {
	bad := errors.New("portal: add, list, revoke, website, prune or data-from\n" + portalUsage)
	if len(args) == 0 {
		return bad
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("portal "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "Caddyfile of schild (default $SCHILD_CONFIG or /etc/schild/Caddyfile)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or data_dir)")
	var sites, allow multiFlag
	fs.Var(&sites, "website", "website id")
	fs.Var(&allow, "allow", contract.CapabilityList())
	all := fs.Bool("all-websites", false, "every website of the gateway, also later ones")
	def := fs.Bool("default", false, "back to the default rights of the key")
	expires := fs.String("expires", "365d", "lifetime in days, 1d to 365d")
	label := fs.String("label", "", "label, e.g. the name of the portal")
	var pos []string
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return fmt.Errorf("portal %s: %w\n%s", sub, err, portalUsage)
		}
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	switch sub {
	case "add", "list", "revoke", "website", "prune", "data-from":
	default:
		return bad
	}
	st, al, err := outbox.Open(*cfgPath, *data)
	if err != nil {
		return err
	}
	defer st.Close()
	c := portalCommand{store: st, audit: al, keys: portal_api_keys.NewStore(st), out: out, now: now, arguments: pos,
		websites: sites, allow: allow, allWebsites: *all, toDefault: *def, expires: *expires, label: *label}
	ctx := context.Background()
	switch sub {
	case "add":
		return c.add(ctx)
	case "list":
		return c.list(ctx)
	case "revoke":
		return c.revoke(ctx)
	case "website":
		return c.setRightsOfWebsite(ctx)
	case "data-from":
		return c.setDataFrom(ctx)
	}
	return c.prune(ctx)
}

// portalCommand is one call of `schild portal`, with its flags.
type portalCommand struct {
	store *store.Store
	audit audit_log.RecordsChanges
	keys  *portal_api_keys.Store
	out   io.Writer
	now   func() time.Time

	// arguments are what stands next to the flags.
	arguments              []string
	websites, allow        multiFlag
	allWebsites, toDefault bool
	expires, label         string
}

func (c *portalCommand) checkWebsites() ([]string, error) {
	ws := slices.Clone([]string(c.websites))
	sort.Strings(ws)
	ws = slices.Compact(ws)
	for _, w := range ws {
		if len(w) > 253 || !portalWebsiteRe.MatchString(w) {
			return nil, fmt.Errorf("website %q is no website id (see the dashboard or `schild status`)", w)
		}
	}
	return ws, nil
}

func (c *portalCommand) add(ctx context.Context) error {
	ws, err := c.checkWebsites()
	if err != nil {
		return fmt.Errorf("portal add: %w", err)
	}
	if c.allWebsites == (len(ws) > 0) {
		return errors.New("portal add: name the websites with --website ID, or every website with --all-websites")
	}
	if len(ws) > contract.MaxKeyWebsites {
		return fmt.Errorf("portal add: at most %d websites per key; use --all-websites", contract.MaxKeyWebsites)
	}
	caps, err := contract.CheckCapabilities(c.allow)
	if err != nil {
		return fmt.Errorf("portal add: --allow: %w", err)
	}
	ttl, err := contract.ParseKeyTTL(c.expires)
	if err != nil {
		return fmt.Errorf("portal add: %w", err)
	}
	lb := strings.TrimSpace(c.label)
	if lb == "" {
		return errors.New("portal add: --label is required: it names the portal in the audit log")
	}
	if len(lb) > 64 {
		return errors.New("portal add: label at most 64 characters")
	}
	for _, r := range lb {
		if r < 0x20 || r == 0x7f {
			return errors.New("portal add: label must not contain control characters")
		}
	}
	secret := contract.NewKey()
	k := portal_api_keys.Key{ID: contract.KeyID(secret), Hash: contract.HashKey(secret), SignKey: base64.StdEncoding.EncodeToString(contract.NewSignKey()),
		Label: lb, AllWebsites: c.allWebsites, Websites: ws, Allow: caps, Created: portal_api_keys.FormatTime(c.now()), Expires: portal_api_keys.FormatTime(c.now().Add(ttl))}
	// The key and its audit entry are one transaction. The entry names
	// the id, never the key, its hash or its signing key.
	if err := c.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := c.keys.Update(ctx, func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) { return append(list, k), nil }); err != nil {
			return err
		}
		rec.Add(audit_log.AuditEntry{Action: "portal_key.add", Operation: "cli:portal add", Actor: audit_log.CLI(command_line.Account()), Subject: k.ID, After: k.Public()})
		return nil
	}); err != nil {
		return err
	}
	scope := "every website"
	if !k.AllWebsites {
		scope = strings.Join(k.Websites, ", ")
	}
	fmt.Fprintf(c.out, "%s\n\nid %s, websites: %s, allows: %s, valid until %s.\nThe key is shown only now; schild stores its SHA-256 only. Keep it in the secret store of the portal backend, never in a browser.\nRevoke it with: schild portal revoke %s\n",
		secret, k.ID, scope, strings.Join(k.Allow, ", "), k.Expires, k.ID)
	return nil
}

func (c *portalCommand) list(ctx context.Context) error {
	list, err := c.keys.List(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tWEBSITES\tALLOWS\tOWN RIGHTS\tEXPIRES\tLABEL")
	for _, k := range list {
		ws := "all"
		if !k.AllWebsites {
			ws = strings.Join(k.Websites, ",")
		}
		var own []string
		for w, caps := range k.PerWebsite {
			own = append(own, w+"="+strings.Join(caps, "+"))
		}
		sort.Strings(own)
		o := "-"
		if len(own) > 0 {
			o = strings.Join(own, " ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.State(c.now()), ws, strings.Join(k.Allow, ","), o, k.Expires[:10], k.Label)
	}
	return tw.Flush()
}

func (c *portalCommand) revoke(ctx context.Context) error {
	if len(c.arguments) != 1 || !contract.ValidKeyID(c.arguments[0]) {
		return errors.New("portal revoke pk_<12 hex>")
	}
	var missing bool
	err := c.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		return c.keys.Update(ctx, func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
			for i := range list {
				if list[i].ID == c.arguments[0] && list[i].Revoked == "" {
					rec.Add(audit_log.AuditEntry{Action: "portal_key.revoke", Operation: "cli:portal revoke", Actor: audit_log.CLI(command_line.Account()), Subject: list[i].ID, Before: list[i].Public()})
					list[i].Revoked = portal_api_keys.FormatTime(c.now())
					return list, nil
				}
			}
			missing = true
			return list, nil
		})
	})
	if err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("portal revoke: no key %s that is not revoked", c.arguments[0])
	}
	fmt.Fprintf(c.out, "revoked %s; the key and every session of it are refused from the next call on\n", c.arguments[0])
	return nil
}

func (c *portalCommand) setRightsOfWebsite(ctx context.Context) error {
	ws, err := c.checkWebsites()
	if err != nil {
		return fmt.Errorf("portal website: %w", err)
	}
	if len(c.arguments) != 1 || !contract.ValidKeyID(c.arguments[0]) || len(ws) != 1 {
		return errors.New("portal website pk_<12 hex> --website ID (--allow CAPABILITY ... | --default)")
	}
	if c.toDefault == (len(c.allow) > 0) {
		return errors.New("portal website: name the rights of the website with --allow, or --default to give it the default of the key again")
	}
	var caps []string
	if !c.toDefault {
		if caps, err = contract.CheckCapabilities(c.allow); err != nil {
			return fmt.Errorf("portal website: --allow: %w", err)
		}
	}
	site := ws[0]
	var problem error
	err = c.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		return c.keys.Update(ctx, func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
			for i := range list {
				k := &list[i]
				if k.ID != c.arguments[0] {
					continue
				}
				if !k.Active(c.now()) {
					problem = fmt.Errorf("portal website: key %s is %s", k.ID, k.State(c.now()))
					return list, nil
				}
				if !k.Covers(site) {
					problem = fmt.Errorf("portal website: %s is no website of key %s", site, k.ID)
					return list, nil
				}
				before := map[string]any{"allow": k.Rights(site), "own": k.PerWebsite[site] != nil}
				if c.toDefault {
					delete(k.PerWebsite, site)
				} else {
					if k.PerWebsite == nil {
						k.PerWebsite = map[string][]string{}
					}
					k.PerWebsite[site] = caps
				}
				after := map[string]any{"allow": k.Rights(site), "own": k.PerWebsite[site] != nil}
				rec.Add(audit_log.AuditEntry{Action: "portal_key.rights", Operation: "cli:portal website", Actor: audit_log.CLI(command_line.Account()), Subject: k.ID, Website: site, Before: before, After: after, IfChanged: true})
				return list, nil
			}
			problem = fmt.Errorf("portal website: no key %s", c.arguments[0])
			return list, nil
		})
	})
	if err != nil {
		return err
	}
	if problem != nil {
		return problem
	}
	if c.toDefault {
		fmt.Fprintf(c.out, "%s has the default rights of %s again\n", site, c.arguments[0])
	} else {
		fmt.Fprintf(c.out, "%s: sessions of %s may ask for %s; a session that holds more is refused from the next call on\n", site, c.arguments[0], strings.Join(caps, ", "))
	}
	return nil
}

func (c *portalCommand) setDataFrom(ctx context.Context) error {
	if len(c.arguments) != 2 || len(c.arguments[0]) > 253 || !portalWebsiteRe.MatchString(c.arguments[0]) {
		return errors.New("portal data-from WEBSITE (TIME | now | none)")
	}
	site, val := c.arguments[0], ""
	switch c.arguments[1] {
	case "none":
	case "now":
		val = portal_api_keys.FormatTime(c.now())
	default:
		t, err := time.Parse(time.RFC3339, c.arguments[1])
		if err != nil || t.After(c.now()) {
			return errors.New("portal data-from: TIME is an RFC 3339 time that is not in the future, e.g. 2026-11-30T12:00:00Z, or now, or none")
		}
		val = portal_api_keys.FormatTime(t)
	}
	err := c.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		raw, err := c.store.Get(ctx, dataFromKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		m := map[string]string{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("data_from: %w", err)
			}
		}
		before := m[site]
		if val == "" {
			delete(m, site)
		} else {
			m[site] = val
		}
		out, err := json.Marshal(m)
		if err != nil {
			return err
		}
		rec.Add(audit_log.AuditEntry{Action: "website.data_from", Operation: "cli:portal data-from", Actor: audit_log.CLI(command_line.Account()), Subject: site, Website: site,
			Before: map[string]any{"data_from": before}, After: map[string]any{"data_from": val}, IfChanged: true})
		return c.store.Put(ctx, dataFromKey, out)
	})
	if err != nil {
		return err
	}
	if val == "" {
		fmt.Fprintf(c.out, "%s: no bound; the integration API answers everything the gateway keeps of it\n", site)
	} else {
		fmt.Fprintf(c.out, "%s: the integration API answers nothing before %s\n", site, val)
	}
	return nil
}

func (c *portalCommand) prune(ctx context.Context) error {
	n := 0
	err := c.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		return c.keys.Update(ctx, func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) {
			// A key stays an hour after its end, so every session it
			// signed is over before its signing key is gone.
			return slices.DeleteFunc(list, func(k portal_api_keys.Key) bool {
				end := portal_api_keys.ParseTime(k.Expires)
				if k.Revoked != "" {
					end = portal_api_keys.ParseTime(k.Revoked)
				}
				if k.Active(c.now()) || c.now().Sub(end) < time.Hour {
					return false
				}
				n++
				rec.Add(audit_log.AuditEntry{Action: "portal_key.remove", Operation: "cli:portal prune", Actor: audit_log.CLI(command_line.Account()), Subject: k.ID, Before: k.Public()})
				return true
			}), nil
		})
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed %d keys that were revoked or expired for more than an hour\n", n)
	return nil
}
