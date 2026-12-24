package for_caddy_config

import (
	"bytes"
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

// tlsEntries returns the entries of the tls app: who issues the certificate
// of a name, and on-demand TLS.
func (sc servingContext) tlsEntries(tlsApp map[string]json.RawMessage) ([]string, error) {
	var out []string
	for _, k := range sortedKeys(tlsApp) {
		v := tlsApp[k]
		switch k {
		case "certificates":
			// The files have a tag and count with the policy that selects
			// them. A folder, a PEM text or the storage has none, so these
			// count in full, and of the names to automate those of the
			// website.
			certs, ok := certificatesServing(v, sc.patterns, sc.anyName)
			if !ok {
				continue
			}
			v = certs
		case "automation":
			// The policies with empty names at the end are dropped, and
			// those without a name of the website too.
			if auto, ok := automationServing(v, sc.patterns, sc.anyName); ok {
				v = auto
			} else {
				continue
			}
		}
		canon, err := canonicalJSON(v)
		if err != nil {
			return nil, err
		}
		out = append(out, "\x00tls\x00"+k+"\x00"+canon)
	}
	return out, nil
}

// certificatesServing is the certificates of the tls app without the files
// that have a tag and without the names to automate that no pattern matches.
// It reports false when nothing of them is left.
func certificatesServing(raw json.RawMessage, patterns []string, anyName bool) (json.RawMessage, bool) {
	var certs map[string]json.RawMessage
	if json.Unmarshal(raw, &certs) != nil {
		return raw, true
	}
	delete(certs, "load_files")
	if a, ok := certs["automate"]; ok {
		var names []string
		if json.Unmarshal(a, &names) == nil && !anyName {
			kept := []string{}
			for _, n := range names {
				if namesOverlap([]string{n}, patterns) {
					kept = append(kept, n)
				}
			}
			if certs["automate"], _ = json.Marshal(kept); len(kept) == 0 {
				delete(certs, "automate")
			}
		}
	}
	if len(certs) == 0 {
		return nil, false
	}
	out, _ := json.Marshal(certs)
	return out, true
}

// automationServing is the automation of the tls app with the policies cut
// down to the names of the patterns and the ones without a name at the end
// dropped. It reports false when nothing of them is left.
func automationServing(raw json.RawMessage, patterns []string, anyName bool) (json.RawMessage, bool) {
	var auto map[string]json.RawMessage
	if json.Unmarshal(raw, &auto) != nil {
		return raw, true
	}
	if p, ok := auto["policies"]; ok {
		if p = withoutEmptyTail(policiesServing(p, []string{"subjects"}, patterns, anyName)); string(p) == "[]" {
			delete(auto, "policies")
		} else {
			auto["policies"] = p
		}
	}
	if len(auto) == 0 {
		return nil, false
	}
	out, _ := json.Marshal(auto)
	return out, true
}

// certificateTags maps the tag of a loaded certificate to its files. The
// adapter numbers the tags through the Caddyfile, so a website with a
// certificate of its own renames the tags of the websites after it.
func certificateTags(raw json.RawMessage) map[string]string {
	var certs struct {
		LoadFiles []struct {
			Certificate string   `json:"certificate"`
			Key         string   `json:"key"`
			Tags        []string `json:"tags"`
		} `json:"load_files"`
	}
	_ = json.Unmarshal(raw, &certs)
	out := map[string]string{}
	for _, f := range certs.LoadFiles {
		for _, t := range f.Tags {
			if _, twice := out[t]; twice {
				out[t] = "" // not to be told apart: the tag stays
				continue
			}
			out[t] = "file\x00" + f.Certificate + "\x00" + f.Key
		}
	}
	return out
}

// untagged is a list of TLS connection policies with the tags of the
// certificates they select replaced by the files.
func untagged(raw json.RawMessage, tags map[string]string) json.RawMessage {
	var list []any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(tags) == 0 || dec.Decode(&list) != nil {
		return raw
	}
	for _, p := range list {
		policy, _ := p.(map[string]any)
		sel, _ := policy["certificate_selection"].(map[string]any)
		anyTag, _ := sel["any_tag"].([]any)
		for i, t := range anyTag {
			if name, ok := t.(string); ok && tags[name] != "" {
				anyTag[i] = tags[name]
			}
		}
	}
	out, _ := json.Marshal(list)
	return out
}

// withoutEmptyTail drops the automation policies at the end of a list that
// hold names and nothing else. The adapter writes one for the websites
// without TLS settings as soon as another website has an issuer of its own.
// Such a policy only keeps its names from a later policy, and at the end
// none follows.
func withoutEmptyTail(raw json.RawMessage) json.RawMessage {
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return raw
	}
	for len(list) > 0 {
		last := list[len(list)-1]
		// Without a name in the list it is a policy for every name.
		var names []string
		if len(last) != 1 || json.Unmarshal(last["subjects"], &names) != nil || len(names) == 0 {
			break
		}
		list = list[:len(list)-1]
	}
	if len(list) == 0 {
		return json.RawMessage("[]")
	}
	out, _ := json.Marshal(list)
	return out
}

// serverTLS says whether a server speaks TLS, which Caddy decides from all
// its websites: it does with a TLS policy or, with automatic HTTPS, with a
// host at the top of its routes that is not skipped. Caddy takes a host as
// written, but for a placeholder: with one, the value is the list of the
// hosts, so that any change of them counts.
//
// Caddy also asks that the Host is the SNI as soon as one policy of the
// server wants a client certificate. That is not compared: the policy of a
// locked website stays, and with it the rule. The first such policy of
// another website makes the server stricter for a website without one, and
// the last one that goes puts it back.
func serverTLS(all map[string]json.RawMessage) string {
	var srv struct {
		Routes []struct {
			Match []struct {
				Host []string `json:"host"`
			} `json:"match"`
		} `json:"routes"`
		Policies []json.RawMessage `json:"tls_connection_policies"`
		Auto     struct {
			Disable bool     `json:"disable"`
			Skip    []string `json:"skip"`
		} `json:"automatic_https"`
	}
	for _, f := range []struct {
		key  string
		into any
	}{{"routes", &srv.Routes}, {"tls_connection_policies", &srv.Policies}, {"automatic_https", &srv.Auto}} {
		if v, ok := all[f.key]; ok {
			if err := json.Unmarshal(v, f.into); err != nil {
				// A form the check does not know: any change counts.
				return "unknown " + f.key + " " + string(v)
			}
		}
	}
	if len(srv.Policies) > 0 {
		return "on"
	}
	if srv.Auto.Disable {
		return "off"
	}
	var hosts []string
	unclear := false
	for _, r := range srv.Routes {
		for _, m := range r.Match {
			for _, h := range m.Host {
				if slices.Contains(srv.Auto.Skip, h) {
					continue
				}
				hosts = append(hosts, h)
				unclear = unclear || strings.ContainsAny(h, "{}")
			}
		}
	}
	switch {
	case unclear:
		sort.Strings(hosts)
		return "hosts " + strings.Join(hosts, " ")
	case len(hosts) > 0:
		return "on"
	}
	return "off"
}

// policiesServing returns the elements of a list of policies that may apply
// to a name one of patterns matches, in their order: those whose list of
// names at path has a name that overlaps a pattern, cut down to these names,
// and those without such a list. The adapter puts websites with the same
// settings into one policy, so a new website must not change the policy of
// another. What is no list of objects stays as it is.
func policiesServing(raw json.RawMessage, path []string, patterns []string, anyName bool) json.RawMessage {
	var list []any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if anyName || dec.Decode(&list) != nil {
		return raw
	}
	kept := []any{}
	for _, p := range list {
		// The object that holds the list of names, and the list.
		holder, _ := p.(map[string]any)
		for _, k := range path[:len(path)-1] {
			if holder == nil {
				break
			}
			holder, _ = holder[k].(map[string]any)
		}
		last := path[len(path)-1]
		var names []any
		if holder != nil {
			names, _ = holder[last].([]any)
		}
		if len(names) == 0 {
			kept = append(kept, p) // for every name, or not to be read
			continue
		}
		own := []any{}
		for _, n := range names {
			if h, ok := n.(string); !ok || namesOverlap([]string{h}, patterns) {
				own = append(own, n)
			}
		}
		if len(own) == 0 {
			continue
		}
		holder[last] = own
		kept = append(kept, p)
	}
	out, _ := json.Marshal(kept)
	return out
}

// automaticHTTPSServing is the automatic HTTPS of a server with its lists
// of skipped names cut down to the names that overlap a pattern.
func automaticHTTPSServing(raw json.RawMessage, patterns []string, anyName bool) json.RawMessage {
	var obj map[string]json.RawMessage
	if anyName || json.Unmarshal(raw, &obj) != nil {
		return raw
	}
	for _, k := range []string{"skip", "skip_certificates"} {
		var names []string
		if v, ok := obj[k]; !ok || json.Unmarshal(v, &names) != nil {
			continue
		}
		kept := []string{}
		for _, n := range names {
			if namesOverlap([]string{n}, patterns) {
				kept = append(kept, n)
			}
		}
		if len(kept) == 0 {
			delete(obj, k) // as without the list
			continue
		}
		obj[k], _ = json.Marshal(kept)
	}
	out, _ := json.Marshal(obj)
	return out
}

func serverOf(entry string) string { s, _, _ := strings.Cut(entry, "\x00"); return s }
