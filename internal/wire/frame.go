// Package wire implements the v1 field format. All lengths are big-endian.
package wire

import "encoding/binary"

const (
	MaxField    = 1 << 20
	MaxEnvelope = MaxField + 4096
	MaxID       = 255
	MaxSet      = 64
	prefix      = "GOFE\x01\x01" // format 1, randomized AES-256-GCM
	overhead    = 12 + 16
)

func Header(set string, version uint32) []byte {
	h := append([]byte(prefix), byte(len(set)))
	h = append(h, set...)
	return binary.BigEndian.AppendUint32(h, version)
}

// Parse returns slices borrowed from the caller. Reject oversized payloads
// before copying the key hint or contacting a provider.
func Parse(data []byte, limit int) (set string, version uint32, header, body []byte, ok bool) {
	if len(data) > MaxEnvelope || len(data) < len(prefix)+1 || string(data[:len(prefix)]) != prefix {
		return
	}
	n := int(data[len(prefix)])
	end := len(prefix) + 1 + n + 4
	size := len(data) - end - overhead
	if n == 0 || n > MaxSet || size < 0 || size > MaxField || size > limit {
		return
	}
	version = binary.BigEndian.Uint32(data[end-4 : end])
	if version == 0 {
		return
	}
	return string(data[len(prefix)+1 : end-4]), version, data[:end], data[end:], true
}

// Short appends a bounded identifier with its one-byte length.
func Short(b []byte, id string) []byte { return append(append(b, byte(len(id))), id...) }
func TakeShort(b []byte) ([]byte, bool) {
	if len(b) == 0 || b[0] == 0 || int(b[0]) >= len(b) {
		return nil, false
	}
	return b[1+int(b[0]):], true
}

func Context(purpose, policy string, tuple []byte) []byte {
	return append(Short(Short(nil, purpose), policy), tuple...)
}
