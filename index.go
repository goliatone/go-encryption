package encryption

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"

	"github.com/goliatone/go-encryption/internal/wire"
)

// Exact preserves string bytes, including whitespace, leading zeroes and case.
const Exact = "exact.v1"

// Lookup deliberately excludes record identity. Use a trusted namespace
// and only enable equality where disclosing repeated values is approved.
type Lookup struct {
	Namespace, Model, Field, Normalizer string
}

func (l Lookup) MarshalValue(value string) ([]byte, error) {
	if l.Normalizer != Exact {
		return nil, ErrUnsupported
	}
	if len(value) > MaxField {
		return nil, ErrInvalidData
	}
	b, err := logicalIDs(l.Namespace, l.Model, l.Field)
	if err != nil {
		return nil, err
	}
	b = wire.Short(b, l.Normalizer)
	return append(binary.BigEndian.AppendUint32(b, uint32(len(value))), value...), nil
}

func validLookup(b []byte) bool {
	rest, ok := afterIDs(b)
	if !ok || len(rest) < 1+len(Exact)+4 || rest[0] != byte(len(Exact)) || string(rest[1:len(Exact)+1]) != Exact {
		return false
	}
	rest = rest[len(Exact)+1:]
	return len(rest)-4 <= MaxField && binary.BigEndian.Uint32(rest) == uint32(len(rest)-4)
}

// IndexField uses a separate provider purpose and the complete HMAC digest.
func (e *Engine) IndexField(ctx context.Context, policy string, lookup []byte) ([]byte, error) {
	if err := e.authorize(ctx, policy); err != nil {
		return nil, err
	}
	if !e.policies[policy].Searchable {
		return nil, ErrUnsupported
	}
	if !validLookup(lookup) {
		return nil, ErrConfig
	}
	return e.use(ctx, KeyRequest{Policy: policy, Purpose: PurposeIndex}, func(_ KeyRef, key []byte) ([]byte, error) {
		mac := hmac.New(sha256.New, key)
		mac.Write(wire.Context("index", policy, nil))
		mac.Write(lookup)
		return mac.Sum(nil), nil
	})
}
