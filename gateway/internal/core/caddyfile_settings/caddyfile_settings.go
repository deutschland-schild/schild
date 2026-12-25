// Package caddyfile_settings reads the settings of a struct from a block of a Caddyfile.
//
// # Problem
//
// The settings of the core and of every module are structs with json tags, which Caddy fills
// from its JSON. An operator writes a Caddyfile. A parser in every module would name every
// setting a second time, and the two would drift apart.
//
// # API
//
// [Read] reads the block the dispenser stands on and returns the JSON object for the struct.
// [ReadLine] reads one line of a block that holds other things beside the settings.
//
// # Details
//
// A setting has the name of its json tag. How it is written follows from its type:
//
//	listen 127.0.0.1:8788          text, a number, or a type that reads itself from text
//	enabled off                    on, off, true or false; the name alone is on
//	allowed_hosts a.example b.example   a list; a second line adds to it, the name alone is
//	                               the empty list
//	tls {                          a struct
//	    cert_file /etc/cert.pem
//	}
//	headers {                      a map: the names are free
//	    X-Tenant shop
//	}
//	entries {                      a list of structs: one block for each; the name alone is
//	                               the empty list
//	    ip 192.0.2.1
//	}
//
// A setting that people can change in the dashboard has the tag `caddyfile:"dashboard"`. Its value
// can be the word dashboard, which says that it is chosen there:
//
//	state dashboard
//
// It is the same as leaving the line out: the setting is not in the result.
//
// An unknown name, a value of the wrong type and a setting that is there twice are errors with
// the file and the line. Defaults and the check of the values stay with the struct.
package caddyfile_settings

import (
	"encoding"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// chosenInDashboard is the value of a setting that the Caddyfile leaves to the dashboard.
const chosenInDashboard = "dashboard"

// setting is what a block may have under one name.
type setting struct {
	typ reflect.Type
	// dashboard says that people can change it in the dashboard.
	dashboard bool
}

// Read reads the block behind the word d stands on. settings is the struct type the result is
// for. Without a block the result is empty.
func Read(d *caddyfile.Dispenser, settings reflect.Type) (map[string]any, error) {
	return readStruct(d, d.Val(), settings)
}

// ReadLine reads the line d stands on, when it begins with the name of a setting in the struct
// type settings. known is false for another name, and nothing is read then. before is what an
// earlier line of the same name gave, nil for the first.
func ReadLine(d *caddyfile.Dispenser, settings reflect.Type, before any) (value any, known bool, err error) {
	key := d.Val()
	field, known := fieldsOf(settings)[key]
	if !known {
		return nil, false, nil
	}
	if before != nil && !isList(field.typ) {
		return nil, true, d.Errf("%s is there twice", key)
	}
	value, err = readValue(d, key, field.typ, before)
	return value, true, err
}

// NamesOf are the names of the settings in the struct type, sorted.
func NamesOf(settings reflect.Type) []string {
	names := []string{}
	for name := range fieldsOf(settings) {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func readStruct(d *caddyfile.Dispenser, name string, t reflect.Type) (map[string]any, error) {
	known := fieldsOf(t)
	return readBlock(d, func(key string) (setting, error) {
		if field, ok := known[key]; ok {
			return field, nil
		}
		if len(known) == 0 {
			return setting{}, d.Errf("%s has no settings", name)
		}
		return setting{}, d.Errf("%s has no setting %q, it has: %s", name, key, strings.Join(NamesOf(t), ", "))
	})
}

// readBlock reads every line of a block. settingOf says what a name stands for.
func readBlock(d *caddyfile.Dispenser, settingOf func(key string) (setting, error)) (map[string]any, error) {
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	out := map[string]any{}
	seen := map[string]bool{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		key := d.Val()
		s, err := settingOf(key)
		if err != nil {
			return nil, err
		}
		if seen[key] && !isList(s.typ) {
			return nil, d.Errf("%s is there twice", key)
		}
		seen[key] = true
		if s.dashboard && d.NextArg() {
			if d.Val() == chosenInDashboard {
				if err := endOfLine(d); err != nil {
					return nil, err
				}
				continue
			}
			d.Prev()
		}
		if out[key], err = readValue(d, key, s.typ, out[key]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readValue reads the value of the setting key. before is what an earlier line gave a list.
func readValue(d *caddyfile.Dispenser, key string, t reflect.Type, before any) (any, error) {
	t = withoutPointer(t)
	if readsItself(t) {
		return readText(d, key, t)
	}
	switch t.Kind() {
	case reflect.Struct:
		return readStruct(d, key, t)
	case reflect.Map:
		return readBlock(d, func(string) (setting, error) { return setting{typ: t.Elem()}, nil })
	case reflect.Slice:
		list, _ := before.([]any)
		if list == nil {
			list = []any{}
		}
		if elem := withoutPointer(t.Elem()); elem.Kind() == reflect.Struct && !readsItself(elem) {
			one, err := readStruct(d, key, elem)
			if len(one) == 0 { // the name alone
				return list, err
			}
			return append(list, one), err
		}
		for d.NextArg() {
			one, err := scalar(d, key, t.Elem())
			if err != nil {
				return nil, err
			}
			list = append(list, one)
		}
		return list, noBlock(d)
	case reflect.Bool:
		if !d.NextArg() {
			return true, noBlock(d)
		}
	default:
		if !d.NextArg() {
			return nil, d.ArgErr()
		}
	}
	v, err := scalar(d, key, t)
	if err != nil {
		return nil, err
	}
	return v, endOfLine(d)
}

// scalar is the word d stands on as a value of the type t.
func scalar(d *caddyfile.Dispenser, key string, t reflect.Type) (any, error) {
	t = withoutPointer(t)
	word := d.Val()
	if readsItself(t) {
		return word, checkText(d, key, t, word)
	}
	switch t.Kind() {
	case reflect.String:
		return word, nil
	case reflect.Bool:
		switch word {
		case "on", "true":
			return true, nil
		case "off", "false":
			return false, nil
		}
		return nil, d.Errf("%s is on or off, not %q", key, word)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(word, 10, t.Bits())
		if err != nil {
			return nil, d.Errf("%s is a whole number, not %q", key, word)
		}
		return n, nil
	case reflect.Float32, reflect.Float64:
		n, err := strconv.ParseFloat(word, t.Bits())
		if err != nil {
			return nil, d.Errf("%s is a number, not %q", key, word)
		}
		return n, nil
	case reflect.Interface: // a number or a word, such as audit_log.keep_days
		if n, err := strconv.ParseInt(word, 10, 64); err == nil {
			return n, nil
		}
		return word, nil
	}
	return nil, d.Errf("%s cannot be set in a Caddyfile (%s)", key, t)
}

func readText(d *caddyfile.Dispenser, key string, t reflect.Type) (any, error) {
	if !d.NextArg() {
		return nil, d.ArgErr()
	}
	word := d.Val()
	if err := checkText(d, key, t, word); err != nil {
		return nil, err
	}
	return word, endOfLine(d)
}

// checkText has the type read the word, so that a wrong one is refused with its line.
func checkText(d *caddyfile.Dispenser, key string, t reflect.Type, word string) error {
	b, err := json.Marshal(word)
	if err != nil {
		return d.WrapErr(err)
	}
	if err := json.Unmarshal(b, reflect.New(t).Interface()); err != nil {
		return d.Errf("%s: %v", key, err)
	}
	return nil
}

func endOfLine(d *caddyfile.Dispenser) error {
	if d.NextArg() {
		return d.ArgErr()
	}
	return noBlock(d)
}

func noBlock(d *caddyfile.Dispenser) error {
	if d.NextBlock(d.Nesting()) {
		return d.Err("a block is not expected here")
	}
	return nil
}

// fieldsOf are the settings of a struct by their json name. Those of an embedded
// struct are its own, as in encoding/json.
func fieldsOf(t reflect.Type) map[string]setting {
	fields := map[string]setting{}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		embedded := withoutPointer(f.Type)
		switch {
		case name == "-":
		case f.Anonymous && name == "" && embedded.Kind() == reflect.Struct:
			for n, own := range fieldsOf(embedded) {
				if _, outer := fields[n]; !outer {
					fields[n] = own
				}
			}
		case name != "" && f.IsExported():
			fields[name] = setting{typ: f.Type, dashboard: f.Tag.Get("caddyfile") == chosenInDashboard}
		}
	}
	return fields
}

func isList(t reflect.Type) bool {
	t = withoutPointer(t)
	return t.Kind() == reflect.Slice && !readsItself(t)
}

func withoutPointer(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

var (
	jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// readsItself says whether the type reads its JSON itself. Such a setting is one word.
func readsItself(t reflect.Type) bool {
	p := reflect.PointerTo(t)
	return p.Implements(jsonUnmarshaler) || p.Implements(textUnmarshaler)
}
