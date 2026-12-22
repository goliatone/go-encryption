package encryption_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	enc "github.com/goliatone/go-encryption"
	"github.com/goliatone/go-encryption/model"
)

func field() model.Field {
	return model.Field{Policy: "identity", Model: "patient.v1", ID: "mrn.v1", Max: enc.MaxField, Normalizer: enc.Exact}
}

func roundTrip[T model.Value](t *testing.T, e *enc.Engine, value T, null bool) {
	t.Helper()
	f := field()
	f.Normalizer = ""
	id := sample().Row
	p, err := model.Encode(t.Context(), e, f, "a", id, value)
	if err != nil || (p.Value == nil) != null || p.Index != nil {
		t.Fatal("encode", err)
	}
	out, err := model.Decode[T](t.Context(), e, f, "a", id, p)
	if err != nil || !reflect.DeepEqual(value, out) {
		t.Fatalf("round trip %T: %v", value, err)
	}
}

func TestValues(t *testing.T) {
	e := engine(t, config(newVault(20)))
	empty := ""
	roundTrip(t, e, "", false)
	roundTrip(t, e, " \xff ", false)
	roundTrip(t, e, &empty, false)
	roundTrip(t, e, (*string)(nil), true)
	roundTrip(t, e, sql.NullString{}, true)
	roundTrip(t, e, sql.NullString{Valid: true}, false)
	roundTrip(t, e, []byte(nil), true)
	roundTrip(t, e, []byte{}, false)
	roundTrip(t, e, []byte{0, 1, 255}, false)
	roundTrip(t, e, json.RawMessage(nil), true)
	roundTrip(t, e, json.RawMessage("null"), false)
	roundTrip(t, e, json.RawMessage(" { \"n\": 1 } \n"), false)
	roundTrip(t, e, time.Time{}, false)
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	roundTrip(t, e, &stamp, false)
	roundTrip(t, e, stamp.In(time.FixedZone("", -3*3600)), false)
	roundTrip(t, e, (*time.Time)(nil), true)
}

func TestValueRejection(t *testing.T) {
	v := newVault(1)
	e := engine(t, config(v))
	f := field()
	f.Normalizer = ""
	id := sample().Row
	ctx := t.Context()
	if _, err := model.Encode(ctx, e, f, "a", id, json.RawMessage("{")); err == nil {
		t.Fatal("invalid JSON")
	}
	if _, err := model.Encode(ctx, e, f, "a", id, time.Time{}.In(time.FixedZone("named", 3600))); err == nil {
		t.Fatal("lossy time")
	}
	if _, err := model.Decode[string](ctx, e, f, "a", id, model.Pair{}); err == nil {
		t.Fatal("non-nullable")
	}
	p, err := model.Encode(ctx, e, f, "a", id, "12")
	if err != nil {
		t.Fatal(err)
	}
	if b, swapErr := model.Decode[[]byte](ctx, e, f, "a", id, p); b != nil || swapErr == nil {
		t.Fatal("type swap")
	}
	before := v.acquired.Load()
	f.Max = 1
	if _, err = model.Encode(ctx, e, f, "a", id, "12"); err == nil {
		t.Fatal("write limit")
	}
	if _, err = model.Decode[string](ctx, e, f, "a", id, p); err == nil || v.acquired.Load() != before {
		t.Fatal("read limit")
	}
}

func TestExactIndex(t *testing.T) {
	ctx := t.Context()
	v := newVault(2)
	e := engine(t, config(v))
	f := field()
	id := sample().Row
	other := enc.Composite(enc.TextPart("a"), enc.UintPart(12))
	p, err := model.Encode(ctx, e, f, "a", id, "0012a")
	if err != nil || len(p.Index) != 32 {
		t.Fatal("index", err)
	}
	q, err := model.Encode(ctx, e, f, "a", other, "0012a")
	if err != nil || !bytes.Equal(p.Index, q.Index) || bytes.Equal(p.Value, q.Value) {
		t.Fatal("cross row", err)
	}
	for _, x := range [][2]string{{"a", "12a"}, {"a", "0012A"}, {"a", "0012a "}, {"b", "0012a"}} {
		idx, idxErr := f.Index(ctx, e, x[0], x[1])
		if idxErr != nil || bytes.Equal(idx, p.Index) {
			t.Fatal("normalization or namespace")
		}
	}
	restarted := engine(t, config(v))
	got, err := model.Decode[string](ctx, restarted, f, "a", id, p)
	if err != nil || got != "0012a" {
		t.Fatal("read", err)
	}
	rebuilt, err := f.Index(ctx, restarted, "a", got)
	if err != nil || !bytes.Equal(rebuilt, p.Index) {
		t.Fatal("rebuild")
	}
	p.Index[0] ^= 1
	if out, err := model.Decode[string](ctx, e, f, "a", id, p); err == nil || out != "" {
		t.Fatal("altered index")
	}
	f.Normalizer = "exact.v2"
	if idx, err := f.Index(ctx, e, "a", "0012a"); idx != nil || !errors.Is(err, enc.ErrUnsupported) {
		t.Fatal("unknown version")
	}
	if v.acquired.Load() != v.released.Load() {
		t.Fatal("lease leak")
	}
}

func TestIndexAuthority(t *testing.T) {
	ctx := t.Context()
	v := newVault(1)
	cfg := config(v)
	cfg.Policies[0].Searchable = false
	if idx, err := field().Index(ctx, engine(t, cfg), "a", "1"); idx != nil || !errors.Is(err, enc.ErrUnsupported) || v.acquired.Load() != 0 {
		t.Fatal("unapproved search")
	}
	e := engine(t, config(v))
	v.onAcquire = func(_ context.Context, g *grant) error {
		if g.purpose == enc.PurposeIndex {
			return errors.New("sensitive")
		}
		return nil
	}
	p, err := model.Encode(ctx, e, field(), "a", sample().Row, "1")
	if !errors.Is(err, enc.ErrProviderUnavailable) || p.Value != nil || p.Index != nil {
		t.Fatal("partial pair")
	}
}

type lookupRow struct {
	ID    [16]byte
	Group *string
	MRN   *string `encrypt:"true,key=identity,searchable"`
	Note  string  `encrypt:"-"`
}

func TestEnrollment(t *testing.T) {
	e := engine(t, config(newVault(0)))
	typ := reflect.TypeFor[lookupRow]()
	s := model.Schema{Model: "patient.v1", ColumnLimit: 63, Mappings: []model.Mapping{{Path: "MRN", ID: "mrn.v1", Column: "mrn", Normalizer: enc.Exact, Max: 128}}}
	fp, err := s.Fingerprint(typ)
	if err != nil || s.Bind(t.Context(), e, typ, fp) != nil {
		t.Fatal("bind", err)
	}
	g := model.Generator{Package: "adopter", Repository: "example.invalid/repository"}
	a, err := g.Generate(typ, s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.Generate(typ, s)
	if err != nil || !bytes.Equal(a, b) || !bytes.Contains(a, []byte("mrn_idx")) {
		t.Fatal("generation")
	}
	s.Mappings[0].ID = "mrn.v2"
	if s.Bind(t.Context(), e, typ, fp) == nil {
		t.Fatal("stale binding")
	}
	s.Mappings[0].Column = "NOTE"
	if _, err = s.Fingerprint(typ); err == nil {
		t.Fatal("case-folded collision")
	}
	s.Mappings[0].Column = "mrn"
	s.ColumnLimit = 5
	if _, err = s.Fingerprint(typ); err == nil {
		t.Fatal("truncated index")
	}
}

func TestInvalidDeclarations(t *testing.T) {
	for _, raw := range []string{`encrypt:"-" encrypt:"true"`, `encrypt:"true`, `encrypt:""`, `encrypt:"-,searchable"`, `encrypt:"true,key=a,key=b"`, `encrypt:"true,index=x"`, `encrypt:"true,unknown"`} {
		typ := reflect.StructOf([]reflect.StructField{{Name: "A", Type: reflect.TypeFor[string](), Tag: `encrypt:"true"`}, {Name: "B", Type: reflect.TypeFor[string](), Tag: reflect.StructTag(raw)}})
		if d, err := model.Inspect(typ); err == nil || d != nil {
			t.Fatal("partial enrollment")
		}
	}
}

func TestStaleTagAndIndexRotation(t *testing.T) {
	ctx := t.Context()
	v := newVault(1)
	e := engine(t, config(v))
	s := model.Schema{Model: "patient.v1", ColumnLimit: 63, Mappings: []model.Mapping{{Path: "MRN", ID: "mrn.v1", Column: "mrn", Normalizer: enc.Exact, Max: 128}}}
	fp, err := s.Fingerprint(reflect.TypeFor[lookupRow]())
	if err != nil {
		t.Fatal(err)
	}
	type removed struct {
		ID         [16]byte
		Group, MRN *string
		Note       string
	}
	if err = s.Bind(ctx, e, reflect.TypeFor[removed](), fp); err == nil {
		t.Fatal("removed declaration")
	}
	f := field()
	id := sample().Row
	p, err := model.Encode(ctx, e, f, "a", id, "0012a")
	if err != nil {
		t.Fatal(err)
	}
	v.onAcquire = func(_ context.Context, g *grant) error {
		if g.purpose == enc.PurposeIndex {
			g.key = bytes.Repeat([]byte{3}, 32)
			g.ref.Version++
		}
		return nil
	}
	if out, readErr := model.Decode[string](ctx, e, f, "a", id, p); readErr == nil || out != "" {
		t.Fatal("stale index accepted")
	}
	// Authorized rebuild obtains the plaintext using only the data lease.
	b := sample()
	b.Namespace = "a"
	aad, err := b.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.OpenField(ctx, f.Policy, aad, p.Value)
	if err != nil {
		t.Fatal(err)
	}
	p.Index, err = f.Index(ctx, e, "a", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if out, readErr := model.Decode[string](ctx, e, f, "a", id, p); readErr != nil || out != "0012a" {
		t.Fatal("rebuild", readErr)
	}
}

func TestReservedSelection(t *testing.T) {
	type row struct {
		ID    [16]byte
		Group *string
		Clear *string `encrypt:"true"`
	}
	s := model.Schema{Model: "patient.v1", DefaultPolicy: "identity", ColumnLimit: 63, Mappings: []model.Mapping{{Path: "Clear", ID: "clear.v1", Column: "sensitive", Max: 128}}}
	g := model.Generator{Package: "adopter", Repository: "example.invalid/repository"}
	src, err := g.Generate(reflect.TypeFor[row](), s)
	if src != nil || !errors.Is(err, enc.ErrConfig) {
		t.Fatal("clear flag can select a protected column")
	}
}
