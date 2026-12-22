package encryption_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	enc "github.com/goliatone/go-encryption"
	"github.com/goliatone/go-encryption/model"
)

// Immutable synthetic v1 reads. These bytes came from a separate Go 1.24.0
// writer using the tuple layout in FORMAT.md, without importing this module.
// Keep the literals on upgrades. Never pin production write randomness.
const (
	v1MRN       = "474f464501010373657400000001205e9221dd181a97584b0837e5460eb45189dea8634ac0c7260bfa8fdd93cda726"
	v1Composite = "474f464501010373657400000001e4ba4c5ab4ff5a65aef9b9ad1da04f062c81c7f57eab3cfba74e39ea2f363623fd"
	v1Empty     = "474f4645010103736574000000016345305857e756025d9959a05dc4969883cb42e9f725a823300607eb"
	v1JSON      = "474f464501010373657400000001e655aab6332f19c3622f546252ad34b355300bb8ef2ec56633925d40ed35179a6ef9f2c5f84d4e5f39"
	v1JSONNull  = "474f46450101037365740000000171f2a5eedb9b8f712dc02940d0542f5f715bff010dc6393622f89991245edac4"
	v1Time      = "474f464501010373657400000001a692337d5bfcb2d3c4c8a987d31f7dcff2d1fe846beb451f5e24305638e3cf0726495a463bc4d3834645a4b8d4ead5101e6181b0d6e5914067a7"
	v1BadTime   = "474f464501010373657400000001ff1c294a92bd08d0c7f6e5139e0792b14b6d3a431d5179f063bd401e041b22af03cc41d693b0bfe8fde6d0423801bf9297c5d1c7"
	v1BadJSON   = "474f4645010103736574000000011937df5e80e29878282b1b8908dd6503943da49d6590b6888fcb824767"
	v1Index     = "3e69d777d407731e8736a492f1a2079110acfe49f1bab00be95fb5d62320eb95"
)

func vectorBytes(t testing.TB, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureID() enc.Identity {
	return enc.UUID([16]byte{0x01, 0x90, 6: 0x70, 8: 0x80, 15: 1})
}

func checkRead[T model.Value](t *testing.T, e *enc.Engine, name, data string, want T) {
	t.Helper()
	f := model.Field{Model: "patient.v1", ID: name, Policy: "identity", Max: enc.MaxField}
	got, err := model.Decode[T](t.Context(), e, f, "site-A", fixtureID(), model.Pair{Value: vectorBytes(t, data)})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("v1 value mismatch", name, err)
	}
}

func TestFrozenValuesV1(t *testing.T) {
	e := engine(t, config(newVault(0)))
	checkRead(t, e, "empty.v1", v1Empty, []byte{})
	checkRead(t, e, "raw.v1", v1JSON, json.RawMessage(" { \"n\": 1 } \n"))
	checkRead(t, e, "raw.v1", v1JSONNull, json.RawMessage("null"))
	checkRead(t, e, "stamp.v1", v1Time, time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC))
}

func TestFrozenIdentityV1(t *testing.T) {
	v := newVault(0)
	// Restore with v2 active and v1 available only for historical reads.
	v.keys[2] = [32]byte{2}
	v.active = 2
	e := engine(t, config(v))
	composite := enc.Composite(enc.TextPart("site-A"), enc.UintPart(12))
	for _, tc := range []struct {
		data       string
		row, other enc.Identity
	}{
		{v1MRN, fixtureID(), composite}, {v1Composite, composite, fixtureID()},
	} {
		pair := model.Pair{Value: vectorBytes(t, tc.data), Index: vectorBytes(t, v1Index)}
		got, err := model.Decode[*string](t.Context(), e, field(), "site-A", tc.row, pair)
		if err != nil || got == nil || *got != "0012a" {
			t.Fatal("historical read", err)
		}
		if out, swapErr := model.Decode[*string](t.Context(), e, field(), "site-A", tc.other, pair); out != nil || !errors.Is(swapErr, enc.ErrInvalidData) {
			t.Fatal("swapped identity")
		}
		pair.Index[0] ^= 1
		if out, indexErr := model.Decode[*string](t.Context(), e, field(), "site-A", tc.row, pair); out != nil || !errors.Is(indexErr, enc.ErrInvalidData) {
			t.Fatal("index mismatch")
		}
	}
	if v.acquired.Load() != v.released.Load() {
		t.Fatal("unreleased lease")
	}
}

func TestFrozenInvalidV1(t *testing.T) {
	e := engine(t, config(newVault(0)))
	f := model.Field{Model: "patient.v1", ID: "raw.v1", Policy: "identity", Max: enc.MaxField}
	// Prove that rejection happens at the serializer, after authentication.
	for _, tc := range []struct {
		field      string
		kind       enc.Type
		data, want string
	}{
		{"raw.v1", enc.JSON, v1BadJSON, "{"},
		{"stamp.v1", enc.Time, v1BadTime, "2026-01-02T03:04:05.000Z"},
	} {
		b, bindErr := (enc.Binding{Namespace: "site-A", Model: "patient.v1", Field: tc.field, Type: tc.kind, Row: fixtureID()}).MarshalBinary()
		if bindErr != nil {
			t.Fatal(bindErr)
		}
		value, readErr := e.OpenField(t.Context(), "identity", b, vectorBytes(t, tc.data))
		if readErr != nil || string(value) != tc.want {
			t.Fatal("invalid fixture framing or authentication", readErr)
		}
	}
	raw, err := model.Decode[json.RawMessage](t.Context(), e, f, "site-A", fixtureID(), model.Pair{Value: vectorBytes(t, v1BadJSON)})
	if raw != nil || !errors.Is(err, enc.ErrInvalidData) {
		t.Fatal("invalid JSON accepted")
	}
	f.ID = "stamp.v1"
	stamp, err := model.Decode[*time.Time](t.Context(), e, f, "site-A", fixtureID(), model.Pair{Value: vectorBytes(t, v1BadTime)})
	if stamp != nil || !errors.Is(err, enc.ErrInvalidData) {
		t.Fatal("noncanonical time accepted")
	}
}

func TestFrozenFramingV1(t *testing.T) {
	v := newVault(0)
	e := engine(t, config(v))
	b, err := fixtureBinding(fixtureID())
	if err != nil {
		t.Fatal(err)
	}
	data := vectorBytes(t, v1MRN)
	for _, pos := range []int{0, 4, 5, 6, 13} {
		changed := bytes.Clone(data)
		changed[pos] = 0
		if pos == 4 || pos == 5 {
			changed[pos] = 2
		}
		out, readErr := e.OpenField(t.Context(), "identity", b, changed)
		if out != nil || !errors.Is(readErr, enc.ErrInvalidData) || v.acquired.Load() != 0 {
			t.Fatal("invalid framing reached provider", pos)
		}
	}
	// Valid key hint, unavailable historical version.
	changed := bytes.Clone(data)
	changed[13] = 2
	out, err := e.OpenField(t.Context(), "identity", b, changed)
	if out != nil || !errors.Is(err, enc.ErrDenied) {
		t.Fatal("unknown key version")
	}
}

func fixtureBinding(id enc.Identity) ([]byte, error) {
	return (enc.Binding{Namespace: "site-A", Model: "patient.v1", Field: "mrn.v1", Type: enc.String, Row: id}).MarshalBinary()
}

// FuzzOpenField exercises the public v1 decoder, including tuple parsing,
// with no seal authority. Failed reads must not disclose a partial value.
func FuzzOpenField(f *testing.F) {
	uuid, err := fixtureBinding(fixtureID())
	if err != nil {
		f.Fatal(err)
	}
	composite, err := fixtureBinding(enc.Composite(enc.TextPart("site-A"), enc.UintPart(12)))
	if err != nil {
		f.Fatal(err)
	}
	data := vectorBytes(f, v1MRN)
	f.Add(uuid, data)
	f.Add(composite, vectorBytes(f, v1Composite))
	f.Add(composite, data)
	f.Add(uuid, data[:7])
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, b, data []byte) {
		v := newVault(0)
		e := engine(t, config(v))
		got, openErr := e.OpenField(t.Context(), "identity", b, data)
		if openErr != nil && got != nil {
			t.Fatal("partial plaintext")
		}
		if openErr == nil && (len(got) > enc.MaxField || len(data) > enc.MaxEnvelope) {
			t.Fatal("size")
		}
		if v.acquired.Load() != v.released.Load() {
			t.Fatal("unreleased lease")
		}
	})
}
