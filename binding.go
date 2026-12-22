package encryption

import (
	"encoding/binary"

	"github.com/goliatone/go-encryption/internal/wire"
)

const (
	MaxField    = wire.MaxField
	MaxEnvelope = wire.MaxEnvelope
)

// Type identifies the lossless v1 field serializer.
type Type byte

const (
	String Type = 1
	Bytes  Type = 2
	JSON   Type = 3
	Time   Type = 4
)

// Identity contains a nonzero UUID or an ordered, typed composite.
type Identity struct{ data []byte }

func UUID(id [16]byte) Identity {
	if id == [16]byte{} {
		return Identity{}
	}
	return Identity{append([]byte{1}, id[:]...)}
}

type Part struct{ data []byte }

func TextPart(s string) Part {
	if len(s) == 0 || len(s) > wire.MaxID {
		return Part{}
	}
	return Part{wire.Short([]byte{1}, s)}
}

func UintPart(n uint64) Part {
	return Part{binary.BigEndian.AppendUint64([]byte{2}, n)}
}

func Composite(parts ...Part) Identity {
	if len(parts) < 2 || len(parts) > 8 {
		return Identity{}
	}
	b := []byte{2, byte(len(parts))}
	for _, p := range parts {
		if len(p.data) == 0 {
			return Identity{}
		}
		b = append(b, p.data...)
	}
	return Identity{b}
}

// Binding uses trusted logical IDs. Changing table names or membership
// must not change these IDs. Use the same bytes for SealField and OpenField.
type Binding struct {
	Namespace, Model, Field string
	Type                    Type
	Row                     Identity
}

func (b Binding) MarshalBinary() ([]byte, error) {
	if b.Type < String || b.Type > Time || len(b.Row.data) == 0 {
		return nil, ErrConfig
	}
	out, err := logicalIDs(b.Namespace, b.Model, b.Field)
	if err != nil {
		return nil, err
	}
	return append(append(out, byte(b.Type)), b.Row.data...), nil
}

func logicalIDs(ns, model, field string) ([]byte, error) {
	out := []byte{1}
	for _, id := range []string{ns, model, field} {
		if len(id) == 0 || len(id) > wire.MaxID {
			return nil, ErrConfig
		}
		out = wire.Short(out, id)
	}
	return out, nil
}

func afterIDs(b []byte) ([]byte, bool) {
	if len(b) == 0 || b[0] != 1 {
		return nil, false
	}
	b = b[1:]
	for range 3 {
		rest, ok := wire.TakeShort(b)
		if !ok {
			return nil, false
		}
		b = rest
	}
	return b, true
}

func validBinding(b []byte) bool {
	rest, ok := afterIDs(b)
	if !ok || len(rest) < 3 || Type(rest[0]) < String || Type(rest[0]) > Time {
		return false
	}
	switch rest[1] {
	case 1:
		return len(rest) == 18 && [16]byte(rest[2:]) != [16]byte{}
	case 2:
		return validParts(rest[2:])
	default:
		return false
	}
}

func validParts(b []byte) bool {
	count := int(b[0])
	if count < 2 || count > 8 {
		return false
	}
	b = b[1:]
	for range count {
		if len(b) == 0 {
			return false
		}
		switch b[0] {
		case 1:
			rest, ok := wire.TakeShort(b[1:])
			if !ok {
				return false
			}
			b = rest
		case 2:
			if len(b) < 9 {
				return false
			}
			b = b[9:]
		default:
			return false
		}
	}
	return len(b) == 0
}

// Valid reports whether construction supplied a complete immutable identity.
func (id Identity) Valid() bool { return len(id.data) > 0 }
