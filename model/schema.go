package model

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"

	enc "github.com/goliatone/go-encryption"
)

// Mapping assigns one protected Go path to a stable logical ID and a physical
// column. Searchable declarations require explicit opt-in to exact.v1 here too.
type Mapping struct {
	Path, ID, Column, Normalizer string
	Max                          int
}

// Schema is the adopter's reviewed mapping. ColumnLimit is the target dialect's
// identifier limit in bytes. Long names are rejected before truncation.
type Schema struct {
	Model, DefaultPolicy string
	ColumnLimit          int
	Mappings             []Mapping
}

type column struct {
	leaf
	Name, Column string
	Field        Field
	Type         enc.Type
	Nullable     bool
}

func (s Schema) resolve(l leaf, m Mapping) (column, error) {
	c := column{leaf: l, Name: l.field.Name}
	c.Column, _, _ = strings.Cut(l.field.Tag.Get("bun"), ",")
	if !l.protected {
		if c.Column == "" {
			c.Column = strings.ToLower(c.Name)
		}
		return c, nil
	}
	if c.Column != "" && c.Column != m.Column {
		return column{}, enc.ErrConfig
	}
	c.Column = m.Column
	if c.Policy == "" {
		c.Policy = s.DefaultPolicy
	}
	if !policyName.MatchString(c.Policy) || l.Searchable != (m.Normalizer != "") {
		return column{}, enc.ErrConfig
	}
	if l.Searchable && c.Index == "" {
		c.Index = c.Column + "_idx"
	}
	var err error
	c.Type, c.Nullable, err = valueType(l.field.Type)
	if err != nil {
		return column{}, err
	}
	c.Field = Field{Model: s.Model, ID: m.ID, Policy: c.Policy, Normalizer: m.Normalizer, Max: m.Max}
	return c, c.Field.validate(c.Type)
}

func (s Schema) columns(t reflect.Type) ([]column, error) {
	var leaves []leaf
	if err := walk(t, nil, "", make(map[reflect.Type]bool), &leaves); err != nil {
		return nil, err
	}
	if s.ColumnLimit < 1 || len(s.Mappings) == 0 {
		return nil, enc.ErrConfig
	}
	mappings := make(map[string]Mapping)
	ids := make(map[string]bool)
	for _, m := range s.Mappings {
		if _, ok := mappings[m.Path]; ok || ids[m.ID] {
			return nil, enc.ErrConfig
		}
		mappings[m.Path] = m
		ids[m.ID] = true
	}
	var result []column
	names := make(map[string]bool)
	for _, l := range leaves {
		m, found := mappings[l.Path]
		if found != l.protected {
			return nil, enc.ErrConfig
		}
		delete(mappings, l.Path)
		c, err := s.resolve(l, m)
		if err != nil {
			return nil, err
		}
		if !reserve(names, c.Column, s.ColumnLimit) || c.Searchable && !reserve(names, c.Index, s.ColumnLimit) {
			return nil, enc.ErrConfig
		}
		result = append(result, c)
	}
	if len(mappings) != 0 {
		return nil, enc.ErrConfig
	}
	return result, nil
}

func reserve(names map[string]bool, name string, limit int) bool {
	folded := strings.ToLower(name)
	if !identifier.MatchString(name) || len(name) > limit || names[folded] {
		return false
	}
	names[folded] = true
	return true
}

// Fingerprint includes ordinary leaves to detect tag removal and changes to
// companion columns. Only ordered slices and structs enter the digest.
func (s Schema) Fingerprint(t reflect.Type) ([32]byte, error) {
	cols, err := s.columns(t)
	if err != nil {
		return [32]byte{}, err
	}
	return s.fingerprint(t, cols)
}

func (s Schema) fingerprint(t reflect.Type, cols []column) ([32]byte, error) {
	var err error
	h := sha256.New()
	encoder := json.NewEncoder(h)
	if err = encoder.Encode([]string{"serializer.v1", t.PkgPath(), t.Name(), s.DefaultPolicy}); err != nil {
		return [32]byte{}, enc.ErrConfig
	}
	for _, c := range cols {
		if err = encoder.Encode([]any{c.Path, c.field.Type.String(), string(c.field.Tag), c.Column, c.Index, c.Type, c.Field}); err != nil {
			return [32]byte{}, enc.ErrConfig
		}
		for _, p := range c.parents {
			if err = encoder.Encode([]string{p.Type.String(), string(p.Tag)}); err != nil {
				return [32]byte{}, enc.ErrConfig
			}
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

// Bind compares the current model with the generated mapping before checking
// capabilities. The adopter separately verifies its live schema and migration marker.
func (s Schema) Bind(ctx context.Context, c enc.FieldCodec, t reflect.Type, want [32]byte) error {
	if err := check(ctx, c); err != nil {
		return err
	}
	cols, err := s.columns(t)
	if err != nil {
		return err
	}
	got, err := s.fingerprint(t, cols)
	if err != nil || got != want {
		return enc.ErrConfig
	}
	for _, col := range cols {
		if col.protected {
			if err = c.CheckPolicy(ctx, col.Policy, col.Searchable); err != nil {
				return err
			}
		}
	}
	return nil
}
