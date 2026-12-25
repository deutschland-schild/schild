// Package config_text writes settings into the Caddyfile of a test. A test has the settings of
// a module as JSON, as Caddy has them, and an operator writes them in the global option schild.
package config_text

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ProxiesOnThisMachine is the global option that takes the client from X-Forwarded-For of a
// request from this machine, as every test sends one.
const ProxiesOnThisMachine = "\tservers {\n\t\ttrusted_proxies static 127.0.0.1/32 ::1/128\n\t}\n"

// The lines between these two are of WithGlobalOptions, which replaces them the next time.
const (
	begin = "\t# begin: options of the test\n"
	end   = "\t# end: options of the test\n"
)

// WithGlobalOptions is caddyfile with options, lines of the global block, behind those it has
// itself, in place of what an earlier call added.
func WithGlobalOptions(caddyfile, options string) string {
	caddyfile = WithoutGlobalOptions(caddyfile)
	added := begin + options + end
	if comments := leadingComments(caddyfile); strings.HasPrefix(caddyfile[comments:], "{\n") {
		return caddyfile[:comments] + "{\n" + added + caddyfile[comments+2:]
	}
	return "{\n" + added + "}\n" + caddyfile
}

// leadingComments is how many bytes of comments and empty lines caddyfile starts with.
func leadingComments(caddyfile string) (n int) {
	for line := range strings.Lines(caddyfile) {
		if line != "\n" && !strings.HasPrefix(line, "#") {
			break
		}
		n += len(line)
	}
	return n
}

// WithoutGlobalOptions is caddyfile as it was before WithGlobalOptions.
func WithoutGlobalOptions(caddyfile string) string {
	before, rest, ok := strings.Cut(caddyfile, begin)
	if !ok {
		return caddyfile
	}
	_, after, _ := strings.Cut(rest, end)
	return strings.TrimPrefix(before+after, "{\n}\n")
}

// SchildOption is the global option schild with settings, the JSON of apps.schild without its
// modules, and the JSON of modules by their name.
func SchildOption(settings string, modules map[string]string) (string, error) {
	var b strings.Builder
	b.WriteString("\tschild {\n")
	if err := writeFields(&b, 2, settings); err != nil {
		return "", err
	}
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		fmt.Fprintf(&b, "\t\t%s {\n", name)
		if err := writeFields(&b, 3, modules[name]); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		b.WriteString("\t\t}\n")
	}
	b.WriteString("\t}\n")
	return b.String(), nil
}

// writeFields writes a line or a block for each field of the JSON object raw.
func writeFields(b *strings.Builder, depth int, raw string) error {
	var fields map[string]any
	d := json.NewDecoder(bytes.NewReader([]byte(raw)))
	d.UseNumber()
	if err := d.Decode(&fields); err != nil {
		return err
	}
	writeObject(b, depth, fields)
	return nil
}

func writeObject(b *strings.Builder, depth int, fields map[string]any) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		writeField(b, depth, name, fields[name])
	}
}

func writeField(b *strings.Builder, depth int, name string, value any) {
	indent := strings.Repeat("\t", depth)
	switch v := value.(type) {
	case nil: // as if it were left out
	case map[string]any:
		fmt.Fprintf(b, "%s%s {\n", indent, word(name))
		writeObject(b, depth+1, v)
		fmt.Fprintf(b, "%s}\n", indent)
	case []any:
		if len(v) > 0 {
			if _, ok := v[0].(map[string]any); ok {
				for _, entry := range v {
					writeField(b, depth, name, entry)
				}
				return
			}
		}
		b.WriteString(indent + word(name))
		for _, entry := range v {
			b.WriteString(" " + word(text(entry)))
		}
		b.WriteString("\n")
	default:
		fmt.Fprintf(b, "%s%s %s\n", indent, word(name), word(text(v)))
	}
}

func text(value any) string {
	if on, ok := value.(bool); ok {
		return map[bool]string{true: "on", false: "off"}[on]
	}
	return fmt.Sprint(value)
}

// word is text as one word of a Caddyfile.
func word(text string) string {
	if text != "" && !strings.ContainsAny(text, " \t\r\n\"`{}#\\") {
		return text
	}
	if strings.Contains(text, `"`) && !strings.Contains(text, "`") {
		return "`" + text + "`"
	}
	return `"` + strings.ReplaceAll(text, `"`, `\"`) + `"`
}
