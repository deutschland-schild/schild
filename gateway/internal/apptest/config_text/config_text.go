// Package config_text writes settings into the Caddyfile of a test. A test has the settings of
// a module as JSON, as Caddy has them, and an operator writes them in the global option schild.
package config_text

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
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
// modules, and the JSON of modules by their name. A module that is off keeps nothing else: the
// Caddyfile has `<name> off` for it.
func SchildOption(settings string, modules map[string]string) (string, error) {
	var b strings.Builder
	b.WriteString("\tschild {\n")
	fields, err := object(settings)
	if err != nil {
		return "", err
	}
	writeObject(&b, 2, fields, nil)
	inBuild := caddymodule.Modules()
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		fields, err := object(modules[name])
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		var t reflect.Type
		if factory, ok := inBuild["schild."+name]; ok {
			t = reflect.TypeOf(factory).Elem()
		}
		writeBlock(&b, 2, name, fields, t)
	}
	b.WriteString("\t}\n")
	return b.String(), nil
}

func object(raw string) (fields map[string]any, err error) {
	d := json.NewDecoder(bytes.NewReader([]byte(raw)))
	d.UseNumber()
	return fields, d.Decode(&fields)
}

// writeBlock writes the settings of the struct type t, nil for one that is not known. What the
// tags of t put behind the name stands there (package caddyfile_settings).
func writeBlock(b *strings.Builder, depth int, name string, fields map[string]any, t reflect.Type) {
	inside := maps.Clone(fields)
	b.WriteString(strings.Repeat("\t", depth) + name)
	for _, f := range fieldsOf(t) {
		value, set := fields[f.json]
		switch {
		case f.has("switch"):
			delete(inside, f.json)
			if on, _ := value.(bool); set && !on || !set && f.typ.Kind() == reflect.Bool { // off by default
				b.WriteString(" off\n")
				return
			}
		case f.has("argument") && set:
			delete(inside, f.json)
			words, many := value.([]any)
			if !many {
				words = []any{value}
			}
			for _, one := range words {
				b.WriteString(" " + word(text(one)))
			}
		}
	}
	if len(inside) == 0 {
		b.WriteString("\n")
		return
	}
	b.WriteString(" {\n")
	writeObject(b, depth+1, inside, t)
	b.WriteString(strings.Repeat("\t", depth) + "}\n")
}

func writeObject(b *strings.Builder, depth int, fields map[string]any, t reflect.Type) {
	known := map[string]field{}
	for _, f := range fieldsOf(t) {
		known[f.json] = f
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		writeField(b, depth, word(name), fields[name], known[name])
	}
}

// writeField writes the lines that begin with name, one word or two.
func writeField(b *strings.Builder, depth int, name string, value any, f field) {
	indent := strings.Repeat("\t", depth)
	one := f.each()
	switch v := value.(type) {
	case nil: // as if it were left out
	case map[string]any:
		if one == "" {
			writeBlock(b, depth, name, v, structOf(f.typ))
			return
		}
		for _, key := range slices.Sorted(maps.Keys(v)) {
			inner := field{}
			for _, of := range fieldsOf(structOf(f.typ)) {
				if of.json == key {
					inner = of
				}
			}
			writeField(b, depth, one+" "+word(key), v[key], inner)
		}
	case []any:
		if one != "" && len(v) == 0 {
			return // no line for none
		}
		if len(v) > 0 {
			if _, ok := v[0].(map[string]any); ok {
				for _, entry := range v {
					writeBlock(b, depth, cmp.Or(one, name), entry.(map[string]any), elementOf(f.typ))
				}
				return
			}
		}
		b.WriteString(indent + name)
		for _, entry := range v {
			b.WriteString(" " + word(text(entry)))
		}
		b.WriteString("\n")
	default:
		fmt.Fprintf(b, "%s%s %s\n", indent, name, word(text(v)))
	}
}

// field is a setting: its name in the JSON, and the words of its tag caddyfile.
type field struct {
	json string
	tags []string
	typ  reflect.Type
}

func (f field) has(tag string) bool { return slices.Contains(f.tags, tag) }

// each is the name that every entry has in the Caddyfile, "" when the tag names none.
func (f field) each() string {
	for _, tag := range f.tags {
		if name, ok := strings.CutPrefix(tag, "each="); ok {
			return name
		}
	}
	return ""
}

func fieldsOf(t reflect.Type) (fields []field) {
	if t == nil {
		return nil
	}
	for _, f := range reflect.VisibleFields(t) {
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" {
			fields = append(fields, field{json: name, tags: strings.Split(f.Tag.Get("caddyfile"), ","), typ: f.Type})
		}
	}
	return fields
}

// structOf is t when it is a struct, or points to one, else nil.
func structOf(t reflect.Type) reflect.Type {
	if t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	return t
}

func elementOf(t reflect.Type) reflect.Type {
	if t == nil || t.Kind() != reflect.Slice {
		return nil
	}
	return structOf(t.Elem())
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
