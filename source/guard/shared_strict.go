// Code shared byte-for-byte between guard/, agents/go/ and agents/windows/go/job/ (Patchplan
// Home 3.3.0); only the package clause differs in the Windows copy.
// scripts/check-shared-sources.py fails the build if the copies differ.
//
// Strict JSON: exactly one JSON value, no BOM, valid UTF-8, size limit, no duplicate
// keys at any depth, object keys must match the target's json tags exactly
// (no case variants), no unknown fields. Package grammar: one definition used by both
// Guard and the Linux agent so the defence-in-depth check is never weaker than the agent.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

var errStrictJSON = errors.New("strict JSON validation failed")

var unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// strictDecode decodes raw into out (a pointer to a struct, slice or map) under the rules above.
func strictDecode(raw []byte, out any, limit int) error {
	return strictDecodeMode(raw, out, limit, false)
}

// tolerantDecode is used for protocol replies and local files whose schema may gain fields in a
// later compatible release: unknown keys are ignored, but duplicates, case variants of known keys,
// BOM, invalid UTF-8 and trailing data are still rejected.
func tolerantDecode(raw []byte, out any, limit int) error {
	return strictDecodeMode(raw, out, limit, true)
}

func strictDecodeMode(raw []byte, out any, limit int, allowUnknown bool) error {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return errStrictJSON
	}
	t := reflect.TypeOf(out)
	if t == nil || t.Kind() != reflect.Pointer {
		return errStrictJSON
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := strictWalk(d, t.Elem(), 0, allowUnknown); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errStrictJSON
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	if !allowUnknown {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(out); err != nil {
		return errStrictJSON
	}
	if _, err := d.Token(); err != io.EOF {
		return errStrictJSON
	}
	return nil
}

// strictFields returns the exact JSON names accepted for a struct type.
func strictFields(t reflect.Type) map[string]reflect.Type {
	fields := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := f.Name
		if tag, ok := f.Tag.Lookup("json"); ok {
			part := strings.Split(tag, ",")[0]
			if part == "-" {
				continue
			}
			if part != "" {
				name = part
			}
		}
		fields[name] = f.Type
	}
	return fields
}

func strictWalk(d *json.Decoder, t reflect.Type, depth int, allowUnknown bool) error {
	if depth > 16 {
		return errStrictJSON
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && reflect.PointerTo(t).Implements(unmarshalerType) {
		t = nil // json.RawMessage and custom decoders: shape is theirs; duplicates are still checked
	}
	tok, err := d.Token()
	if err != nil {
		return errStrictJSON
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			var fields map[string]reflect.Type
			var elem reflect.Type
			switch {
			case t == nil || t.Kind() == reflect.Interface:
			case t.Kind() == reflect.Struct:
				fields = strictFields(t)
			case t.Kind() == reflect.Map && t.Key().Kind() == reflect.String:
				elem = t.Elem()
			default:
				return errStrictJSON
			}
			// Duplicates are detected case-insensitively: encoding/json would otherwise let
			// "ID" override "id".
			seen := map[string]bool{}
			lower := map[string]bool{}
			for name := range fields {
				lower[strings.ToLower(name)] = true
			}
			for d.More() {
				keyTok, err := d.Token()
				key, ok := keyTok.(string)
				folded := strings.ToLower(key)
				if err != nil || !ok || seen[folded] {
					return errStrictJSON
				}
				seen[folded] = true
				next := elem
				if fields != nil {
					ft, known := fields[key]
					if !known && (!allowUnknown || lower[folded]) {
						return errStrictJSON // unknown key, or a case variant of a known key
					}
					next = ft
				}
				if err := strictWalk(d, next, depth+1, allowUnknown); err != nil {
					return err
				}
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return errStrictJSON
			}
		case '[':
			var elem reflect.Type
			if t != nil && t.Kind() != reflect.Interface {
				if t.Kind() != reflect.Slice && t.Kind() != reflect.Array {
					return errStrictJSON
				}
				elem = t.Elem()
			}
			for d.More() {
				if err := strictWalk(d, elem, depth+1, allowUnknown); err != nil {
					return err
				}
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return errStrictJSON
			}
		default:
			return errStrictJSON
		}
	case nil:
		// null is accepted only where the Go type can hold it; the typed decode decides.
	default:
		// Scalars: the typed decode with DisallowUnknownFields checks the type.
	}
	return nil
}

// Package grammar (Home 3.3.0). Linux names must be plain package IDs as reported by the
// local inventory: apt "name" or "name:arch" (Debian architecture only), dnf "name.arch",
// zypper/apk "name". Anything a package manager could read as an operator, provide,
// capability kind or removal marker is rejected: leading '-', trailing '+' or '-', globs,
// '/', '=', '<', '>', '(' and kind prefixes such as "so:", "cmd:", "pattern:", "patch:".
var (
	linuxPackageBase = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,119}$`)
	debianArch       = map[string]bool{"amd64": true, "arm64": true, "i386": true, "armhf": true, "armel": true,
		"ppc64el": true, "s390x": true, "riscv64": true, "mips64el": true, "all": true}
	kbPattern     = regexp.MustCompile(`^KB[0-9]{4,10}$`)
	wingetPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,149}$`)
)

func linuxPackageName(s string) bool {
	if len(s) == 0 || len(s) > 120 {
		return false
	}
	name, arch, hasArch := strings.Cut(s, ":")
	if hasArch && !debianArch[arch] {
		return false
	}
	return linuxPackageBase.MatchString(name) && !strings.HasSuffix(name, "+") && !strings.HasSuffix(name, "-") &&
		!strings.HasSuffix(name, ".") && !strings.Contains(name, "..")
}

// packageNameFor validates one package or exclusion for a job channel.
func packageNameFor(channel, s string) bool {
	switch channel {
	case "linux":
		return linuxPackageName(s)
	case "windows-update":
		return kbPattern.MatchString(s)
	case "winget":
		return wingetPattern.MatchString(s) && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
	}
	return false
}
