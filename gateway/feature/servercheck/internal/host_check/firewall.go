package host_check

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
)

// ruleset is what the firewall check needs from nft or iptables-save.
type ruleset struct {
	InputPolicy string // accept, drop, reject, unknown ("" when no input chain)
	InputRules  int    // rules in input chains
	// InputFilters: an input chain drops or rejects by service (port,
	// interface, anything but a plain list of source addresses) or hands
	// over to ufw or firewalld. Blocklists of source addresses (fail2ban,
	// CrowdSec bouncers, manual bans) do not count: every service stays
	// reachable for everybody else.
	InputFilters bool
	// InputCatchAll: an input chain drops or rejects whatever reaches it
	// without any match (firewalld's final reject, a last "drop"), the
	// default deny of a ruleset whose policy is accept.
	InputCatchAll   bool
	Docker          bool // DOCKER chains exist
	DockerUserRules int  // rules in DOCKER-USER besides a plain return
	UFW             bool // ufw chains exist
	Firewalld       bool // firewalld tables exist
}

var (
	nftPolicyRe = regexp.MustCompile(`policy\s+(accept|drop|reject)`)
	// quotedRe blanks quoted strings (comments, log prefixes) before rules
	// are split into words.
	quotedRe = regexp.MustCompile(`"[^"]*"`)
)

// nftDropRule reports whether an nft rule ends in drop or reject.
func nftDropRule(words []string) bool {
	for i, w := range words {
		if w == "drop" || w == "reject" {
			// "reject with icmpx admin-prohibited", "drop comment ..."
			return i == len(words)-1 || words[i+1] == "with" || words[i+1] == "comment"
		}
	}
	return false
}

// nftCatchAll: drop or reject with nothing but counters, logging and a
// comment before it.
func nftCatchAll(words []string) bool {
	i := 0
	for i < len(words) {
		switch words[i] {
		case "counter":
			i++
			if i+3 < len(words) && words[i] == "packets" && words[i+2] == "bytes" {
				i += 4
			}
			continue
		case "log":
			i++
			for i+1 < len(words) && (words[i] == "prefix" || words[i] == "level" || words[i] == "flags" || words[i] == "group") {
				i += 2
			}
			continue
		}
		break
	}
	return i < len(words) && (words[i] == "drop" || words[i] == "reject")
}

// sourceBlocklist: the rule matches listed source addresses (ip saddr
// @set, -s ADDR, --match-set SET src) and nothing negated.
func sourceBlocklist(line string) bool {
	if strings.Contains(line, "!=") || strings.Contains(line, "! -s ") || strings.Contains(line, "! --match-set") {
		return false
	}
	return strings.Contains(line, "saddr ") || strings.Contains(line, " -s ") || strings.Contains(line, "--match-set ") && strings.Contains(line, " src")
}

// parseNftRuleset parses `nft list ruleset` (text), all address families together.
func parseNftRuleset(b []byte) ruleset { return parseNft(b, "") }

// parseNftFamily parses `nft list ruleset` for one address family ("ip" or
// "ip6"): its own tables and the inet tables, which filter both. A packet
// over IPv6 never passes a table of the family ip, so a default deny there
// says nothing about IPv6.
func parseNftFamily(b []byte, family string) ruleset { return parseNft(b, family) }

// nftState is what the parseNft loop keeps while it walks one ruleset.
type nftState struct {
	r       ruleset
	family  string // "" reads every family, else only family and inet
	chain   string
	inInput bool
	skip    bool // inside a table the family filter leaves out
}

// parseNft reads `nft list ruleset` line by line. A table line ends the chain
// it was in, so a chain of the same name in another table starts over.
func parseNft(b []byte, family string) ruleset {
	st := nftState{r: ruleset{}, family: family}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		st.line(strings.TrimSpace(sc.Text()))
	}
	return st.r
}

// line takes one trimmed ruleset line into the state.
func (st *nftState) line(line string) {
	switch {
	case strings.HasPrefix(line, "table "):
		st.tableLine(line)
	case st.skip:
	case strings.HasPrefix(line, "chain "):
		st.chainLine(strings.Fields(line))
	case strings.HasPrefix(line, "type filter hook input"):
		st.inputHook(line)
	case line == "}" || line == "":
	default:
		st.ruleLine(line)
	}
}

// tableLine starts a table. The family filter leaves out tables of the other
// family; the tables of the family inet filter both.
func (st *nftState) tableLine(line string) {
	f := strings.Fields(line)
	if len(f) >= 3 {
		st.skip = st.family != "" && f[1] != st.family && f[1] != "inet"
		if f[2] == "firewalld" && !st.skip {
			st.r.Firewalld = true
		}
	}
	st.chain, st.inInput = "", false
}

// chainLine starts a chain and records the software whose chains exist.
func (st *nftState) chainLine(f []string) {
	if len(f) >= 2 {
		st.chain = f[1]
	}
	st.inInput = false
	switch {
	case st.chain == "DOCKER" || st.chain == "DOCKER-USER" || strings.HasPrefix(st.chain, "DOCKER-"):
		st.r.Docker = true
	case strings.HasPrefix(st.chain, "ufw-"):
		st.r.UFW = true
	}
}

// inputHook records the policy of an input hook: a hook without a policy
// accepts, and the stricter of all input hooks wins.
func (st *nftState) inputHook(line string) {
	st.inInput = true
	policy := "accept"
	if m := nftPolicyRe.FindStringSubmatch(line); m != nil {
		policy = m[1]
	}
	st.r.InputPolicy = strictest(st.r.InputPolicy, policy)
}

// ruleLine counts a rule and records whether it filters or denies. A type
// line is no rule.
func (st *nftState) ruleLine(line string) {
	if !strings.HasPrefix(line, "type ") {
		if st.inInput {
			st.inputRule(line)
		}
		if st.chain == "DOCKER-USER" && !st.isDockerReturn(line) {
			st.r.DockerUserRules++
		}
	}
}

// inputRule counts an input rule and records whether it filters a service
// or drops everything that reaches it.
func (st *nftState) inputRule(line string) {
	st.r.InputRules++
	words := strings.Fields(quotedRe.ReplaceAllString(line, `""`))
	switch {
	case nftCatchAll(words):
		st.r.InputCatchAll, st.r.InputFilters = true, true
	case nftDropRule(words) && !sourceBlocklist(line) && !strings.Contains(line, "ct state invalid"):
		st.r.InputFilters = true
	case strings.Contains(line, "jump ufw-"):
		st.r.InputFilters = true
	}
}

// isDockerReturn reports the lines of DOCKER-USER that are no rule of their
// own: a plain return and a bare counter line.
func (st *nftState) isDockerReturn(line string) bool {
	return line == "return" || strings.HasSuffix(line, " return") || strings.HasPrefix(line, "counter packets")
}

// strictest keeps the stricter of two input policies (several input hooks
// all have to pass a packet).
func strictest(a, b string) string {
	rank := map[string]int{"": 0, "unknown": 0, "accept": 1, "reject": 2, "drop": 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

var iptPolicyRe = regexp.MustCompile(`^:INPUT\s+(ACCEPT|DROP|REJECT)`)

// iptState is what the parseIptablesSave loop keeps while it walks the dump.
type iptState struct {
	r     ruleset
	table string
}

// parseIptablesSave parses `iptables-save` output.
func parseIptablesSave(b []byte) ruleset {
	st := iptState{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		st.line(strings.TrimSpace(sc.Text()))
	}
	return st.r
}

// line takes one trimmed dump line into the state.
func (st *iptState) line(line string) {
	switch {
	case strings.HasPrefix(line, "*"):
		st.table = line[1:]
	case strings.HasPrefix(line, ":"):
		st.chainLine(line)
	case st.table == "filter" && strings.HasPrefix(line, "-A INPUT "):
		st.inputRule(line)
	case st.table == "filter" && strings.HasPrefix(line, "-A DOCKER-USER "):
		if !strings.HasSuffix(line, "-j RETURN") {
			st.r.DockerUserRules++
		}
	}
}

// chainLine reads a chain declaration: the filter table carries the input
// policy, every table carries the chains that name ufw, firewalld or Docker.
func (st *iptState) chainLine(line string) {
	if st.table == "filter" {
		if m := iptPolicyRe.FindStringSubmatch(line); m != nil {
			st.r.InputPolicy = strictest(st.r.InputPolicy, strings.ToLower(m[1]))
		}
	}
	name := strings.Fields(line[1:])
	if len(name) == 0 {
		return
	}
	switch {
	case strings.HasPrefix(name[0], "DOCKER"):
		st.r.Docker = true
	case strings.HasPrefix(name[0], "ufw-"):
		st.r.UFW = true
	case strings.HasPrefix(name[0], "IN_public") || strings.HasPrefix(name[0], "INPUT_ZONES"):
		st.r.Firewalld = true
	}
}

// inputRule counts an INPUT rule of the filter table and records whether it
// filters a service or drops everything that reaches it. Blocklists of
// source addresses and invalid-state drops do not count.
func (st *iptState) inputRule(line string) {
	st.r.InputRules++
	drop := strings.Contains(line, "-j DROP") || strings.Contains(line, "-j REJECT")
	switch {
	case drop && iptCatchAll(line):
		st.r.InputCatchAll, st.r.InputFilters = true, true
	case drop && !sourceBlocklist(line) && !strings.Contains(line, "--ctstate INVALID") && !strings.Contains(line, "--state INVALID"):
		st.r.InputFilters = true
	case strings.Contains(line, "-j ufw-") || strings.Contains(line, "-j INPUT_"):
		st.r.InputFilters = true
	}
}

// iptCatchAll: "-A INPUT -j DROP" or "-j REJECT [--reject-with X]" with at
// most a comment, no match.
func iptCatchAll(line string) bool {
	w := strings.Fields(quotedRe.ReplaceAllString(line, `""`))[2:] // after "-A INPUT"
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case "-j":
			i++ // DROP or REJECT
		case "--reject-with", "--comment":
			i++
		case "-m":
			if i+1 < len(w) && w[i+1] == "comment" {
				i++
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

var (
	ufwEnabledRe = regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*"?(yes|no)"?`)
	ufwPolicyRe  = regexp.MustCompile(`(?m)^\s*DEFAULT_INPUT_POLICY\s*=\s*"?(ACCEPT|DROP|REJECT)"?`)
)

// firewallRead is what checkFirewall learned about the host's firewall
// configuration and rulesets before it reports findings.
type firewallRead struct {
	rs, rs6   *ruleset // IPv4 and IPv6 rulesets; nil when unreadable
	src       string   // nft or iptables
	rerr      error
	ufwOn     bool
	ufwPolicy string
	fwdOn     bool
}

// filtersIncoming reports whether a ruleset filters incoming traffic. One that
// was not readable (nil) counts as none.
func (rs *ruleset) filtersIncoming() bool {
	return rs != nil && (rs.InputPolicy == "drop" || rs.InputPolicy == "reject" || rs.InputFilters)
}

// deniesIncoming reports whether a ruleset has a default deny or catch-all
// drop for incoming traffic; false for one that was not readable (nil).
func (rs *ruleset) deniesIncoming() bool {
	return rs != nil && (rs.InputPolicy == "drop" || rs.InputPolicy == "reject" || rs.InputCatchAll)
}

// readUfwConfig reads what the unprivileged user can read: ufw and
// firewalld configuration.
func (c *checker) readUfwConfig() (ufwOn bool, ufwPolicy string) {
	if b, err := c.env.ReadFile("/etc/ufw/ufw.conf", 64<<10); err == nil {
		if m := ufwEnabledRe.FindSubmatch(b); m != nil {
			ufwOn = string(m[1]) == "yes"
		}
	}
	if b, err := c.env.ReadFile("/etc/default/ufw", 64<<10); err == nil {
		if m := ufwPolicyRe.FindSubmatch(b); m != nil {
			ufwPolicy = strings.ToLower(string(m[1]))
		}
	}
	return ufwOn, ufwPolicy
}

// readRulesets reads the ruleset via nft, falling back to iptables-save.
func (c *checker) readRulesets() (rs, rs6 *ruleset, src string, rerr error) {
	var nftEmpty, noIptables bool
	res, err := c.env.Run(c.ctx, cmdNft)
	if err == nil && res.Exit == 0 && len(bytes.TrimSpace(res.Stdout)) > 0 {
		r, r6 := parseNftFamily(res.Stdout, "ip"), parseNftFamily(res.Stdout, "ip6")
		rs, rs6, src = &r, &r6, "nft"
	} else {
		rerr = err
		nftEmpty = err == nil && res.Exit == 0
		rs, rs6, src, rerr, noIptables = c.readIptables(rerr)
	}
	// nft answered as root with no table at all and there is no iptables
	// that could hold rules nft does not show: the host has no rules. That
	// is a result ("Keine Firewall auf dem Server aktiv"), not an unreadable ruleset.
	if rs == nil && nftEmpty && noIptables && c.env.IsRoot() {
		rs, rs6, src, rerr = &ruleset{}, &ruleset{}, "nft", nil
	}
	return rs, rs6, src, rerr
}

// readIptables reads IPv4 and IPv6 rules with iptables-save after nft gave
// no usable ruleset. It returns the rulesets, the updated error, and
// whether iptables is not installed.
func (c *checker) readIptables(rerr error) (rs, rs6 *ruleset, src string, nextErr error, noIptables bool) {
	nextErr = rerr
	res2, err2 := c.env.Run(c.ctx, cmdIptablesSave)
	if err2 == nil && res2.Exit == 0 && len(bytes.TrimSpace(res2.Stdout)) > 0 {
		r := parseIptablesSave(res2.Stdout)
		rs, src, nextErr = &r, "iptables", nil
		// iptables-save lists the IPv4 rules only.
		if res6, err6 := c.env.Run(c.ctx, cmdIp6tablesSave); err6 == nil && res6.Exit == 0 && len(bytes.TrimSpace(res6.Stdout)) > 0 {
			r6 := parseIptablesSave(res6.Stdout)
			rs6 = &r6
		}
		return rs, rs6, src, nextErr, false
	}
	noIptables = err2 == errNotInstalled
	if rerr == nil || readErr(rerr) == reasonNotInstalled {
		nextErr = err2
		if err2 == nil {
			nextErr = errPermissionLike
		}
	}
	return nil, nil, "", nextErr, noIptables
}

func (c *checker) readFirewall() firewallRead {
	ufwOn, ufwPolicy := c.readUfwConfig()
	fwdOn := exists(c.env, "/etc/systemd/system/multi-user.target.wants/firewalld.service")
	c.facts.dockerPresent = exists(c.env, "/var/run/docker.sock") || exists(c.env, "/run/docker.sock") || exists(c.env, "/usr/bin/dockerd")
	// The ruleset itself needs CAP_NET_ADMIN.
	rs, rs6, src, rerr := c.readRulesets()
	if rs != nil && rs.Docker {
		c.facts.dockerPresent = true
	}
	return firewallRead{rs: rs, rs6: rs6, src: src, rerr: rerr, ufwOn: ufwOn, ufwPolicy: ufwPolicy, fwdOn: fwdOn}
}

func (c *checker) checkFirewall() {
	st := c.readFirewall()
	// IPv6 has its own rules. They count when the host has an address
	// that is reachable over IPv6; without one nothing arrives that way.
	v6 := st.rs != nil && c.publicIPv6()
	active6 := st.rs6.filtersIncoming()
	deny6 := st.rs6.deniesIncoming()
	fixOn := fixFirewallOn(c.facts.family, c.facts.sshPort)
	c.reportFirewallActive(st, fixOn, v6, active6)
	c.reportFirewallDefaultIncoming(st, fixOn, v6, deny6)
	c.reportFirewallDockerBypass(st)
}

// reportFirewallActive reports firewall.active for the active IPv4/IPv6
// filtering ruleset. A default deny or catch-all rule counts as filtering.
func (c *checker) reportFirewallActive(st firewallRead, fixOn string, v6, active6 bool) {
	const area = "firewall"
	src, rs, rs6 := st.src, st.rs, st.rs6
	ev := hc.Evidence{Source: src}
	active, how := false, ""
	switch {
	case rs.filtersIncoming():
		active, how = true, src
	case st.ufwOn:
		active, how = true, "ufw"
	case st.fwdOn:
		active, how = true, "firewalld"
	}
	if how != "" {
		ev.Source = how
	}
	ev.Enabled = bp(active)
	needs := needsNetAdmin
	switch {
	case active && how == src && v6 && rs6 == nil:
		c.add(unreadable("firewall.active", area, "Ob die Firewall auch IPv6 filtert, ließ sich nicht lesen.", reasonPermission, needs, hc.Evidence{Source: src}))
	case active && how == src && v6 && !active6:
		c.add(finding("firewall.active", area, "high", "Firewall filtert IPv6 nicht",
			"Für IPv4 werden eingehende Verbindungen gefiltert, für IPv6 nicht. Der Server hat eine öffentliche IPv6-Adresse: jeder Dienst, der auf ihr lauscht, ist darüber von außen erreichbar, auch wenn die Firewall ihn für IPv4 sperrt. IPv6 braucht eigene Regeln (ip6tables, nft-Tabellen der Familie ip6 oder inet; bei ufw IPV6=yes in /etc/default/ufw).",
			"", hc.Evidence{Source: src, Enabled: bp(false)}))
	case active:
		c.add(ok("firewall.active", area, "Firewall ist aktiv", "Eingehende Verbindungen werden gefiltert ("+how+").", ev))
	case rs != nil:
		c.add(finding("firewall.active", area, "high", "Keine Firewall auf dem Server aktiv",
			"Auf dem Server selbst werden eingehende Verbindungen nicht gefiltert. Jeder Dienst, der auf einer Netzwerkadresse lauscht, ist dann von außen erreichbar, wenn nicht eine Firewall deines Hosters davor filtert. Die sieht der Check vom Server aus nicht. Hast du eine solche Firewall, kannst du den Befund im Dashboard als akzeptiert markieren. Eine Firewall lässt nur durch, was du freigibst. Gib vor dem Einschalten den SSH-Port frei, sonst sperrst du dich aus.",
			fixOn, ev))
	default:
		c.add(unreadable("firewall.active", area, "Ob eine Firewall filtert, ließ sich nicht lesen (weder ufw noch firewalld eingerichtet, Regeln nicht lesbar).", reasonOr(st.rerr, reasonPermission), needs, hc.Evidence{Source: "nft"}))
	}
}

// inputPolicy resolves the effective default incoming policy and its source
// from the ruleset or the ufw/firewalld configuration.
func (st firewallRead) inputPolicy() (policy, psrc string) {
	psrc = st.src
	switch {
	case st.rs != nil && st.rs.InputPolicy != "":
		policy = st.rs.InputPolicy
		if policy == "accept" && st.rs.InputCatchAll {
			// Accept policy with a final drop/reject rule (firewalld). Rules
			// that drop only some ports or addresses leave the rest open.
			policy = "reject"
		}
	case st.ufwOn && st.ufwPolicy != "":
		policy, psrc = st.ufwPolicy, "ufw"
	case st.fwdOn:
		policy, psrc = "reject", "firewalld"
	case st.rs != nil:
		policy = "accept"
	}
	return policy, psrc
}

// reportFirewallDefaultIncoming reports firewall.default_incoming.
func (c *checker) reportFirewallDefaultIncoming(st firewallRead, fixOn string, v6, deny6 bool) {
	const area = "firewall"
	policy, psrc := st.inputPolicy()
	pev := hc.Evidence{Source: psrc, Policy: policy, Expected: sp("drop")}
	needs := needsNetAdmin
	switch policy {
	case "drop", "reject":
		if psrc == st.src && v6 && st.rs6 == nil {
			c.add(unreadable("firewall.default_incoming", area, "Die Grundregel für eingehende Verbindungen über IPv6 ließ sich nicht lesen.", reasonPermission, needs, hc.Evidence{Source: st.src}))
			return
		}
		if psrc == st.src && v6 && !deny6 {
			c.add(finding("firewall.default_incoming", area, "medium", "Über IPv6 ist eingehend alles erlaubt",
				"Für IPv4 wird abgewiesen, was keine Regel erlaubt. Für IPv6 lässt die Grundregel alles durch, was keine Regel ausdrücklich sperrt, und der Server hat eine öffentliche IPv6-Adresse. Setze für IPv6 dieselbe Grundregel wie für IPv4.",
				"", hc.Evidence{Source: st.src, Policy: "accept", Expected: sp("drop")}))
			return
		}
		c.add(ok("firewall.default_incoming", area, "Eingehend gilt: abweisen, was nicht erlaubt ist", "Verbindungen, die keine Regel erlaubt, werden abgewiesen.", pev))
	case "accept":
		c.add(finding("firewall.default_incoming", area, "medium", "Eingehend ist alles erlaubt",
			"Die Grundregel für eingehende Verbindungen lässt alles durch, was keine Regel ausdrücklich sperrt. Üblich ist es umgekehrt: alles abweisen und nur nötige Ports freigeben.",
			fixOn, pev))
	default:
		c.add(unreadable("firewall.default_incoming", area, "Die Grundregel für eingehende Verbindungen ließ sich nicht lesen.", reasonOr(st.rerr, reasonPermission), needs, hc.Evidence{Source: "nft"}))
	}
}

// reportFirewallDockerBypass reports firewall.docker_bypass.
func (c *checker) reportFirewallDockerBypass(st firewallRead) {
	const area = "firewall"
	const bid = "firewall.docker_bypass"
	dev := hc.Evidence{Source: st.src, Enabled: bp(c.facts.dockerPresent)}
	if dev.Source == "" {
		dev.Source = "nft"
	}
	needs := needsNetAdmin
	switch {
	case !c.facts.dockerPresent:
		c.add(ok(bid, area, "Kein Docker gefunden", "Docker ist nicht installiert, es kann also keine Regeln an der Firewall vorbei setzen.", dev))
	case !st.ufwOn && !st.fwdOn:
		c.add(ok(bid, area, "Docker ohne ufw oder firewalld", "Docker setzt seine Regeln direkt; ufw oder firewalld, die umgangen werden könnten, sind nicht aktiv. Welche Ports Docker veröffentlicht, steht im Bereich Ports.", dev))
	case st.rs == nil:
		c.add(unreadable(bid, area, "Ob Docker-Ports an ufw oder firewalld vorbei offen sind, ließ sich nicht lesen.", reasonOr(st.rerr, reasonPermission), needs, dev))
	case st.rs.DockerUserRules > 0:
		c.add(ok(bid, area, "Docker-Ports werden zusätzlich gefiltert", "In der Kette DOCKER-USER stehen eigene Regeln, die vor Docker greifen.", dev))
	default:
		fw := "ufw"
		if !st.ufwOn {
			fw = "firewalld"
		}
		c.add(finding(bid, area, "medium", "Docker-Ports umgehen "+fw,
			"Ports, die ein Container veröffentlicht (ports: in docker compose), sind von außen erreichbar, auch wenn "+fw+" sie sperrt: Docker trägt seine Regeln vor "+fw+" ein. Binde solche Ports an 127.0.0.1 oder filtere sie in der Kette DOCKER-USER.",
			"", dev))
	}
}

// publicIPv6 reports whether an interface has a global unicast IPv6
// address (2000::/3). Loopback, link-local and unique local addresses
// (fc00::/7) are not reachable from the internet.
func (c *checker) publicIPv6() bool {
	b, err := c.env.ReadFile("/proc/net/if_inet6", 1<<20)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		// address, interface index, prefix length, scope, flags, name
		f := strings.Fields(line)
		if len(f) >= 6 && len(f[0]) == 32 && (f[0][0] == '2' || f[0][0] == '3') && f[3] == "00" {
			return true
		}
	}
	return false
}

// errPermissionLike marks a ruleset read that returned no usable output.
var errPermissionLike = &permErr{}

type permErr struct{}

func (*permErr) Error() string { return "permission denied" }

func reasonOr(err error, def string) string {
	if err == nil || err == errPermissionLike {
		return def
	}
	if r := readErr(err); r != reasonNotSupported {
		return r
	}
	return def
}
