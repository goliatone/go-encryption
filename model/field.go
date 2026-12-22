package model

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"reflect"
	"unicode/utf8"

	enc "github.com/goliatone/go-encryption"
	"github.com/goliatone/go-encryption/internal/wire"
)

// Field is a reviewed logical mapping. An empty Normalizer disables equality.
type Field struct {
	Model, ID, Policy, Normalizer string
	Max                           int
}

// Pair stores both SQL columns. Nil means SQL NULL. Selection is external.
type Pair struct{ Value, Index []byte }

func (f Field) validate(kind enc.Type) error {
	if !policyName.MatchString(f.Policy) || f.Max < 1 || f.Max > enc.MaxField {
		return enc.ErrConfig
	}
	for _, name := range []string{f.Model, f.ID} {
		if len(name) == 0 || len(name) > 255 || !utf8.ValidString(name) {
			return enc.ErrConfig
		}
	}
	if f.Normalizer != "" && (kind != enc.String || f.Normalizer != enc.Exact) {
		return enc.ErrUnsupported
	}
	return nil
}

func check(ctx context.Context, c enc.FieldCodec) error {
	if ctx == nil || c == nil {
		return enc.ErrConfig
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan:
		if v.IsNil() {
			return enc.ErrConfig
		}
	}
	return ctx.Err()
}

func prepare[T Value](ctx context.Context, c enc.FieldCodec, f Field, ns string, id enc.Identity) ([]byte, bool, error) {
	if err := check(ctx, c); err != nil {
		return nil, false, err
	}
	kind, nullable, err := valueType(reflect.TypeFor[T]())
	if err != nil {
		return nil, false, err
	}
	if err = f.validate(kind); err != nil {
		return nil, false, err
	}
	b, err := (enc.Binding{Namespace: ns, Model: f.Model, Field: f.ID, Row: id, Type: kind}).MarshalBinary()
	return b, nullable, err
}

// Index computes an approved exact match token. Verify decrypted candidates
// with the original string before accepting a match.
func (f Field) Index(ctx context.Context, c enc.FieldCodec, ns, value string) ([]byte, error) {
	if err := check(ctx, c); err != nil {
		return nil, err
	}
	if err := f.validate(enc.String); err != nil {
		return nil, err
	}
	if len(value) > f.Max {
		return nil, enc.ErrInvalidData
	}
	lookup := enc.Lookup{Namespace: ns, Model: f.Model, Field: f.ID, Normalizer: f.Normalizer}
	b, err := lookup.MarshalValue(value)
	if err != nil {
		return nil, err
	}
	idx, err := c.IndexField(ctx, f.Policy, b)
	if err != nil {
		return nil, err
	}
	if len(idx) != sha256.Size {
		return nil, enc.ErrInvalidData
	}
	return idx, nil
}

// Encode encrypts a selected value. On any failure discard both columns.
func Encode[T Value](ctx context.Context, c enc.FieldCodec, f Field, ns string, id enc.Identity, v T) (Pair, error) {
	binding, _, err := prepare[T](ctx, c, f, ns, id)
	if err != nil {
		return Pair{}, err
	}
	raw, err := encodeValue(v, f.Max)
	if err != nil || raw == nil {
		return Pair{}, err
	}
	if len(raw) > f.Max {
		return Pair{}, enc.ErrInvalidData
	}
	data, err := c.SealField(ctx, f.Policy, binding, raw)
	if err != nil {
		return Pair{}, err
	}
	if _, _, _, _, ok := wire.Parse(data, f.Max); !ok {
		return Pair{}, enc.ErrInvalidData
	}
	p := Pair{Value: data}
	if f.Normalizer != "" {
		p.Index, err = f.Index(ctx, c, ns, string(raw))
		if err != nil {
			return Pair{}, err
		}
	}
	return p, nil
}

// Decode authenticates the value and recomputes the index before returning
// anything to the caller. Reject a split pair even on nullable fields.
func Decode[T Value](ctx context.Context, c enc.FieldCodec, f Field, ns string, id enc.Identity, p Pair) (T, error) {
	var zero T
	binding, nullable, err := prepare[T](ctx, c, f, ns, id)
	if err != nil {
		return zero, err
	}
	if p.Value == nil && nullable && p.Index == nil {
		return zero, nil
	}
	if _, _, _, _, ok := wire.Parse(p.Value, f.Max); !ok {
		return zero, enc.ErrInvalidData
	}
	if f.Normalizer == "" && p.Index != nil || f.Normalizer != "" && len(p.Index) != sha256.Size {
		return zero, enc.ErrInvalidData
	}
	raw, err := c.OpenField(ctx, f.Policy, binding, p.Value)
	if err != nil {
		return zero, err
	}
	if len(raw) > f.Max {
		return zero, enc.ErrInvalidData
	}
	if f.Normalizer != "" {
		idx, indexErr := f.Index(ctx, c, ns, string(raw))
		if indexErr != nil {
			return zero, indexErr
		}
		if !hmac.Equal(idx, p.Index) {
			return zero, enc.ErrInvalidData
		}
	}
	return decodeValue[T](raw)
}
