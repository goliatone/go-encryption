package model

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"

	enc "github.com/goliatone/go-encryption"
)

// Declaration is a protected leaf. An empty result from Inspect means legacy.
type Declaration struct {
	Path, Policy, Index string
	Searchable          bool
}

var identifier = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
var policyName = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$")

// Read every occurrence. StructTag.Lookup alone hides duplicates after a skip.
func tag(raw string) (string, bool, error) {
	var value string
	var seen bool
	for raw = strings.TrimLeft(raw, " "); raw != ""; raw = strings.TrimLeft(raw, " ") {
		key, tail, ok := strings.Cut(raw, ":")
		if !ok || key == "" || strings.ContainsAny(key, " \"\t\r\n") || !strings.HasPrefix(tail, "\"") {
			return "", false, enc.ErrConfig
		}
		quoted, err := strconv.QuotedPrefix(tail)
		if err != nil {
			return "", false, enc.ErrConfig
		}
		raw = tail[len(quoted):]
		if raw != "" && raw[0] != ' ' {
			return "", false, enc.ErrConfig
		}
		if key != "encrypt" {
			continue
		}
		if seen || strings.Contains(quoted, "\\") {
			return "", false, enc.ErrConfig
		}
		seen = true
		value = quoted[1 : len(quoted)-1]
	}
	return value, seen, nil
}

func parse(raw string) (Declaration, error) {
	var d Declaration
	parts := strings.Split(raw, ",")
	if parts[0] != "true" {
		return d, enc.ErrConfig
	}
	for _, option := range parts[1:] {
		k, v, has := strings.Cut(option, "=")
		switch {
		case k == "searchable" && !has && !d.Searchable:
			d.Searchable = true
		case k == "key" && d.Policy == "" && policyName.MatchString(v):
			d.Policy = v
		case k == "index" && d.Index == "" && identifier.MatchString(v):
			d.Index = v
		default:
			return Declaration{}, enc.ErrConfig
		}
	}
	if d.Index != "" && !d.Searchable {
		return Declaration{}, enc.ErrConfig
	}
	return d, nil
}

type leaf struct {
	Declaration
	field     reflect.StructField
	parents   []reflect.StructField
	protected bool
}

func walk(t reflect.Type, parents []reflect.StructField, prefix string, stack map[reflect.Type]bool, out *[]leaf) error {
	if t == nil || t.Kind() != reflect.Struct || stack[t] {
		return enc.ErrConfig
	}
	stack[t] = true
	defer delete(stack, t)
	for i := range t.NumField() {
		f := t.Field(i)
		v, found, err := tag(string(f.Tag))
		if err != nil {
			return err
		}
		active := found && v != "-"
		nested := f.Type
		if nested.Kind() == reflect.Pointer {
			nested = nested.Elem()
		}
		if f.Anonymous && nested.Kind() == reflect.Struct {
			if active {
				return enc.ErrUnsupported
			}
			if err = walk(nested, append(parents, f), prefix+f.Name+".", stack, out); err != nil {
				return err
			}
			continue
		}
		l, err := newLeaf(f, parents, prefix, v, active)
		if err != nil {
			return err
		}
		*out = append(*out, l)
	}
	return nil
}

func newLeaf(f reflect.StructField, parents []reflect.StructField, prefix, v string, active bool) (leaf, error) {
	l := leaf{field: f, parents: append([]reflect.StructField(nil), parents...), protected: active}
	if active {
		d, err := parse(v)
		if err != nil {
			return leaf{}, err
		}
		kind, _, typeErr := valueType(f.Type)
		if typeErr != nil || !f.IsExported() || d.Searchable && kind != enc.String {
			return leaf{}, enc.ErrUnsupported
		}
		l.Declaration = d
	}
	l.Path = prefix + f.Name
	return l, nil
}

// Inspect walks by type, including nil embedded pointers and aliases.
// Reject the entire declaration on malformed, duplicate or unsupported tags.
func Inspect(t reflect.Type) ([]Declaration, error) {
	var leaves []leaf
	if err := walk(t, nil, "", make(map[reflect.Type]bool), &leaves); err != nil {
		return nil, err
	}
	var result []Declaration
	for _, l := range leaves {
		if l.protected {
			result = append(result, l.Declaration)
		}
	}
	return result, nil
}
