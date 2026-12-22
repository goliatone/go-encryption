package encryption

import (
	"context"
	"crypto/aes"
	"crypto/cipher"

	"github.com/goliatone/go-encryption/internal/wire"
)

func randomized(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDenied
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrUnsupported
	}
	return aead, nil
}

// SealField authenticates the complete header, policy and canonical Binding.
// A present empty value is valid. Callers handle SQL NULL outside the engine.
func (e *Engine) SealField(ctx context.Context, policy string, binding, plain []byte) ([]byte, error) {
	if err := e.authorize(ctx, policy); err != nil {
		return nil, err
	}
	if !validBinding(binding) {
		return nil, ErrConfig
	}
	if len(plain) > MaxField {
		return nil, ErrInvalidData
	}
	return e.use(ctx, KeyRequest{Policy: policy, Purpose: PurposeSeal}, func(ref KeyRef, key []byte) ([]byte, error) {
		a, err := randomized(key)
		if err != nil {
			return nil, err
		}
		h := wire.Header(ref.SetID, ref.Version)
		aad := append(wire.Context("field", policy, binding), h...)
		return a.Seal(h, nil, plain, aad), nil
	})
}

// OpenField uses the untrusted header only as a lookup hint under the
// caller's policy. No plaintext is returned on failure.
func (e *Engine) OpenField(ctx context.Context, policy string, binding, data []byte) ([]byte, error) {
	if err := e.authorize(ctx, policy); err != nil {
		return nil, err
	}
	if !validBinding(binding) {
		return nil, ErrConfig
	}
	set, version, h, body, ok := wire.Parse(data, MaxField)
	if !ok {
		return nil, ErrInvalidData
	}
	r := KeyRequest{Policy: policy, Purpose: PurposeOpen, Ref: KeyRef{SetID: set, Version: version}}
	return e.use(ctx, r, func(_ KeyRef, key []byte) ([]byte, error) {
		a, err := randomized(key)
		if err != nil {
			return nil, err
		}
		aad := append(wire.Context("field", policy, binding), h...)
		plain, err := a.Open([]byte{}, nil, body, aad)
		if err != nil {
			return nil, ErrInvalidData
		}
		return plain, nil
	})
}
