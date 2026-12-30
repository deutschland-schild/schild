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
// [ReadLine] reads one line of a block that holds other things beside the settings. [List] is the
// way back: every setting with its value, written as in a Caddyfile.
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
//	entry 192.0.2.1 {              a list of structs: one block for each
//	    label office
//	}
//
// The tag caddyfile says more about a field. Its words are separated by commas:
//
//   - argument: the value stands behind the name of the block, as in Caddy's `admin
//     localhost:2019`, and not inside it. Several such fields come in their order, and a list
//     takes all that is left: `tls cert.pem key.pem`.
//   - switch: the block switches the thing on, and `off` behind its name off, as in Caddy's
//     `admin off`. The field is a bool and has no line of its own.
//   - size: the number is a size in bytes, written as in Caddy: 10MB or 64MiB.
//   - each=<name>: the field holds many things, and in the Caddyfile each has a block or a line
//     of its own under this name, with what it is behind it, as in Caddy's `log <name> {`. That
//     is an entry of a list (whose fields have an argument), a field of a struct, or a key of a
//     map: `rate_limit search {`, `scenario path_probing {`, `preset_limit wordpress-login off`.
//   - dashboard: people can change the setting in the dashboard. Its value can be the word
//     dashboard, which says that it is chosen there: `mode dashboard`. It is the same as
//     leaving the line out: the setting is not in the result.
//   - secret: a value can be a password or a token. [List] says so, and whoever shows settings
//     leaves the value out.
//   - "-", alone: the setting is in the JSON only, and a Caddyfile has it elsewhere.
//
// A length of time has the type caddy.Duration and is written as in Caddy: 10s, 1h30m or 7d.
//
// An unknown name, a value of the wrong type and a setting that is there twice are errors with
// the file and the line. Defaults and the check of the values stay with the struct.
package caddyfile_settings

import (
	"cmp"
	"encoding"
	"encoding/json"
	"iter"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/dustin/go-humanize"
)

// chosenInDashboard is the value of a setting that the Caddyfile leaves to the dashboard.
const chosenInDashboard = "dashboard"

// switchedOff stands behind the name of a block that has a switch.
const switchedOff = "off"

// setting is what a block may have under one name.
type setting struct {
	typ reflect.Type
	// dashboard says that people can change it in the dashboard.
	dashboard bool
	// argument and onOff are for what stands behind the name of the block.
	argument, onOff bool
	size            bool
	secret          bool
	// omitZero: the zero value stands for a setting that nobody set.
	omitZero bool
	// json is the name in the JSON of Caddy. In the Caddyfile a setting of many has the
	// name of one: rate_limit there, rate_limits in the JSON.
	json string
	each bool
}

func (s setting) inBlock() bool { return !s.argument && !s.onOff }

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
	value, err = readValue(d, key, field, before)
	return value, true, err
}

// NamesOf are the names of the settings that a block for the struct type can have, sorted.
func NamesOf(settings reflect.Type) []string {
	names := []string{}
	for name, field := range fieldsOf(settings) {
		if field.inBlock() {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func readStruct(d *caddyfile.Dispenser, name string, t reflect.Type) (map[string]any, error) {
	known := fieldsOf(t)
	behindName, off, err := readArguments(d, t)
	if err != nil || off {
		return behindName, err
	}
	out, err := readBlock(d, func(key string) (setting, error) {
		field, ok := known[key]
		names := NamesOf(t)
		switch {
		case ok && field.inBlock():
			return field, nil
		case ok && field.argument:
			return setting{}, d.Errf("%s stands behind the name: %s <%s>", key, name, key)
		case ok:
			return setting{}, d.Errf("%s has no setting %q: the block switches it on, and `%s off` off", name, key, name)
		case len(names) == 0:
			return setting{}, d.Errf("%s has no settings", name)
		}
		return setting{}, d.Errf("%s has no setting %q, it has: %s", name, key, strings.Join(names, ", "))
	})
	if err != nil {
		return nil, err
	}
	maps.Copy(out, behindName)
	return out, nil
}

// readArguments reads what stands behind the name of a block. off says that the block is
// switched off: nothing else can follow.
func readArguments(d *caddyfile.Dispenser, t reflect.Type) (values map[string]any, off bool, err error) {
	values = map[string]any{}
	arguments := []string{}
	for f := range allFields(t) {
		name, field, ok := settingOf(f)
		if ok && field.argument {
			arguments = append(arguments, name)
		}
		if ok && field.onOff {
			if d.NextArg() {
				if d.Val() == switchedOff {
					return map[string]any{field.json: false}, true, endOfLine(d)
				}
				d.Prev()
			}
			values[field.json] = true
		}
	}
	known := fieldsOf(t)
	for _, name := range arguments {
		typ := withoutPointer(known[name].typ)
		if isList(typ) {
			list := []any{}
			for d.NextArg() {
				one, err := scalar(d, name, setting{typ: typ.Elem()})
				if err != nil {
					return nil, false, err
				}
				list = append(list, one)
			}
			if len(list) > 0 {
				values[name] = list
			}
			break
		}
		if !d.NextArg() {
			break
		}
		if values[name], err = scalar(d, name, known[name]); err != nil {
			return nil, false, err
		}
	}
	return values, false, nil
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
		if seen[key] && !isList(s.typ) && !s.each {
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
		name := cmp.Or(s.json, key)
		if s.each && !isList(s.typ) {
			out[name], err = readOneOf(d, key, s, out[name])
		} else {
			out[name], err = readValue(d, key, s, out[name])
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readOneOf reads one field of a struct, or one key of a map, that stands behind key: `scenario
// path_probing {`. before is what the earlier lines gave.
func readOneOf(d *caddyfile.Dispenser, key string, s setting, before any) (any, error) {
	all, _ := before.(map[string]any)
	if all == nil {
		all = map[string]any{}
	}
	if !d.NextArg() {
		return nil, d.ArgErr()
	}
	one := d.Val()
	t := withoutPointer(s.typ)
	inner := setting{dashboard: s.dashboard}
	if t.Kind() == reflect.Map {
		inner.typ = t.Elem()
	} else {
		field, ok := fieldsOf(t)[one]
		if !ok {
			return nil, d.Errf("there is no %s %q, there are: %s", key, one, strings.Join(NamesOf(t), ", "))
		}
		inner = field
	}
	if _, twice := all[one]; twice {
		return nil, d.Errf("%s %s is there twice", key, one)
	}
	value, err := readValue(d, key+" "+one, inner, nil)
	if err != nil {
		return nil, err
	}
	all[one] = value
	return all, nil
}

// readValue reads the value of the setting key. before is what an earlier line gave a list.
func readValue(d *caddyfile.Dispenser, key string, s setting, before any) (any, error) {
	t := withoutPointer(s.typ)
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
			if err == nil && len(one) == 0 { // the name alone
				err = d.ArgErr()
			}
			return append(list, one), err
		}
		for d.NextArg() {
			one, err := scalar(d, key, setting{typ: t.Elem()})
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
	v, err := scalar(d, key, s)
	if err != nil {
		return nil, err
	}
	return v, endOfLine(d)
}

// scalar is the word d stands on as a value of the type t.
func scalar(d *caddyfile.Dispenser, key string, s setting) (any, error) {
	t := withoutPointer(s.typ)
	word := d.Val()
	if s.size {
		bytes, err := humanize.ParseBytes(word)
		if err != nil || bytes > math.MaxInt64 {
			return nil, d.Errf("%s is a size such as 10MB, not %q", key, word)
		}
		return int64(bytes), nil
	}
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
	for f := range allFields(t) {
		if name, s, ok := settingOf(f); ok {
			if _, outer := fields[name]; !outer {
				fields[name] = s
			}
		}
	}
	return fields
}

// allFields are the fields of a struct in their order, and after them those of the structs
// embedded in it.
func allFields(t reflect.Type) iter.Seq[reflect.StructField] {
	return func(yield func(reflect.StructField) bool) {
		embedded := []reflect.Type{}
		for f := range t.Fields() {
			if inner := withoutPointer(f.Type); f.Anonymous && f.Tag.Get("json") == "" && inner.Kind() == reflect.Struct {
				embedded = append(embedded, inner)
				continue
			}
			if !yield(f) {
				return
			}
		}
		for _, inner := range embedded {
			for f := range allFields(inner) {
				if !yield(f) {
					return
				}
			}
		}
	}
}

// settingOf reads the tags of a field. ok is false for one that is no setting.
func settingOf(f reflect.StructField) (name string, s setting, ok bool) {
	name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" || name == "-" || !f.IsExported() || f.Tag.Get("caddyfile") == "-" {
		return "", setting{}, false
	}
	s.typ, s.json, s.omitZero = f.Type, name, options != ""
	for word := range strings.SplitSeq(f.Tag.Get("caddyfile"), ",") {
		switch word {
		case "dashboard":
			s.dashboard = true
		case "argument":
			s.argument = true
		case "switch":
			s.onOff = true
		case "size":
			s.size = true
		case "secret":
			s.secret = true
		default:
			if one, ok := strings.CutPrefix(word, "each="); ok {
				name, s.each = one, true
			}
		}
	}
	return name, s, true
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
