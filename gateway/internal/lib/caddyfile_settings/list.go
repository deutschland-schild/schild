package caddyfile_settings

import (
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/size_settings"
)

// Listed is one setting of a struct with its value.
type Listed struct {
	// Path are the names in the Caddyfile with dots between them: crs.mode, or
	// scenario.path_probing.count. What stands behind the name of the block itself has the
	// path "": in `metrics 127.0.0.1:9101` the address.
	Path string
	// Value is written as in the Caddyfile, "" for a setting without one.
	Value string
	// Given: the setting is in the JSON the settings came from.
	Given bool
	// Secret and Dashboard are the tags of the field.
	Secret, Dashboard bool
}

// List is the way back from Read: every setting of settings, a struct or a pointer to one.
// given is the JSON object the settings came from, before they had their defaults.
func List(settings reflect.Value, given json.RawMessage) []Listed {
	l := &lister{}
	l.structure("", valueOf(settings), blockOf(given))
	return l.listed
}

type lister struct{ listed []Listed }

// givenBlock is a JSON object by its keys, nil for anything else.
type givenBlock map[string]json.RawMessage

func blockOf(raw json.RawMessage) givenBlock {
	var block givenBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	return block
}

func (l *lister) add(path, value string, given bool, s setting) {
	l.listed = append(l.listed, Listed{Path: path, Value: value, Given: given, Secret: s.secret, Dashboard: s.dashboard})
}

// structure lists what stands behind the name of a block, and then its lines.
func (l *lister) structure(path string, v reflect.Value, given givenBlock) {
	l.lines(path, v, given, l.behindName(path, v, given))
}

// behindName lists what stands behind the name of a block. off: the block is switched off.
func (l *lister) behindName(path string, v reflect.Value, given givenBlock) (off bool) {
	var words []string
	behind, isGiven, on, secret := false, false, false, false
	for f := range allFields(v.Type()) {
		_, field, ok := settingOf(f)
		if !ok || field.inBlock() {
			continue
		}
		behind, secret = true, secret || field.secret
		if _, one := given[field.json]; one {
			isGiven = true
		}
		value := valueOf(fieldByName(v, f.Name))
		switch {
		case !field.onOff:
			if text := textOf(value, field); text != "" {
				words = append(words, text)
			}
		case value.IsValid(): // else nobody has decided, and the module does
			on, off = value.Bool(), !value.Bool()
		}
	}
	switch {
	case off:
		l.add(path, switchedOff, isGiven, setting{secret: secret})
	case len(words) > 0:
		l.add(path, strings.Join(words, " "), isGiven, setting{secret: secret})
	case on:
		l.add(path, "on", isGiven, setting{secret: secret})
	case behind:
		l.add(path, "", isGiven, setting{secret: secret})
	}
	return off
}

// lines lists the settings inside a block. Nothing of a block that is off applies, so only what
// the config gives it is there.
func (l *lister) lines(path string, v reflect.Value, given givenBlock, off bool) {
	for f := range allFields(v.Type()) {
		name, field, ok := settingOf(f)
		if !ok || !field.inBlock() {
			continue
		}
		raw, isGiven := given[field.json]
		if off && !isGiven {
			continue
		}
		l.setting(below(path, name), valueOf(fieldByName(v, f.Name)), field, raw)
	}
}

// setting lists the line or the block of one name. given is nil when the config does not have it.
func (l *lister) setting(path string, v reflect.Value, s setting, given json.RawMessage) {
	t := withoutPointer(s.typ)
	switch {
	case readsItself(t):
		l.add(path, textOf(v, s), given != nil, s)
	case t.Kind() == reflect.Struct:
		if !v.IsValid() {
			v = reflect.Zero(t)
		}
		l.structure(path, v, blockOf(given))
	case t.Kind() == reflect.Map:
		l.keys(path, v, s, given)
	case t.Kind() == reflect.Slice && isBlock(t.Elem()):
		l.elements(path, v, s, given)
	default:
		l.add(path, textOf(v, s), given != nil, s)
	}
}

// keys lists one setting for each key of a map.
func (l *lister) keys(path string, v reflect.Value, s setting, given json.RawMessage) {
	if !v.IsValid() || v.Len() == 0 {
		l.add(path, "", given != nil, s)
		return
	}
	block, values := blockOf(given), map[string]reflect.Value{}
	for key, value := range v.Seq2() {
		values[key.String()] = value
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		l.setting(below(path, key), valueOf(values[key]), setting{typ: v.Type().Elem(), secret: s.secret, dashboard: s.dashboard}, block[key])
	}
}

// elements lists the blocks of a list. One is named by what stands behind its name, else by its
// place.
func (l *lister) elements(path string, v reflect.Value, s setting, given json.RawMessage) {
	if !v.IsValid() || v.Len() == 0 {
		l.add(path, "", given != nil, s)
		return
	}
	var all []json.RawMessage
	_ = json.Unmarshal(given, &all) // what is no list gives nothing
	for i := range v.Len() {
		var block givenBlock
		if i < len(all) {
			block = blockOf(all[i])
		}
		element, name := valueOf(v.Index(i)), &lister{}
		name.behindName("", element, block)
		if len(name.listed) == 0 || name.listed[0].Value == "" || name.listed[0].Secret {
			l.structure(below(path, strconv.Itoa(i+1)), element, block)
			continue
		}
		l.lines(below(path, name.listed[0].Value), element, block, false)
	}
}

// isBlock: a thing of this type has a block of its own.
func isBlock(t reflect.Type) bool {
	t = withoutPointer(t)
	return t.Kind() == reflect.Struct && !readsItself(t)
}

// textOf is a value as somebody writes it in a Caddyfile, "" for none.
func textOf(v reflect.Value, s setting) string {
	if !v.IsValid() || s.omitZero && v.IsZero() {
		return ""
	}
	if d, ok := v.Interface().(caddy.Duration); ok {
		return duration_settings.Text(time.Duration(d))
	}
	if readsItself(v.Type()) {
		return wordOf(v)
	}
	switch v.Kind() {
	case reflect.Slice:
		words := make([]string, v.Len())
		for i := range words {
			words[i] = textOf(valueOf(v.Index(i)), setting{typ: v.Type().Elem()})
		}
		return strings.Join(words, " ")
	case reflect.Bool:
		if v.Bool() {
			return "on"
		}
		return switchedOff
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if s.size {
			return size_settings.Text(v.Int())
		}
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', -1, v.Type().Bits())
	case reflect.String:
		return v.String()
	}
	return fmt.Sprint(v.Interface())
}

// wordOf is the word of a type that reads itself from text.
func wordOf(v reflect.Value) string {
	p := reflect.New(v.Type())
	p.Elem().Set(v)
	if m, ok := p.Interface().(encoding.TextMarshaler); ok {
		if text, err := m.MarshalText(); err == nil {
			return string(text)
		}
		return ""
	}
	raw, err := json.Marshal(p.Interface())
	if err != nil {
		return ""
	}
	var word string
	if json.Unmarshal(raw, &word) == nil {
		return word
	}
	return string(raw)
}

func below(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// fieldByName finds a field of a struct or of one embedded in it. The zero Value when it lies
// in an embedded pointer that is nil.
func fieldByName(v reflect.Value, name string) reflect.Value {
	f, _ := v.Type().FieldByName(name)
	field, err := v.FieldByIndexErr(f.Index)
	if err != nil {
		return reflect.Value{}
	}
	return field
}

// valueOf is v without pointers, the zero Value for nil.
func valueOf(v reflect.Value) reflect.Value {
	for v.IsValid() && v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	return v
}
