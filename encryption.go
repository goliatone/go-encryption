// Package encryption defines the field codec and provider contracts.
package encryption

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Stable error categories never incorporate inputs or raw provider errors.
// Caller cancellation and deadlines are returned as the standard context errors.
var (
	ErrConfig              = errors.New("encryption: invalid configuration")
	ErrUnsupported         = errors.New("encryption: unsupported operation")
	ErrDenied              = errors.New("encryption: access denied")
	ErrProviderUnavailable = errors.New("encryption: provider unavailable")
	ErrInvalidData         = errors.New("encryption: invalid stored data")
	ErrConflict            = errors.New("encryption: conflict")
	ErrClosed              = errors.New("encryption: engine closed")
)

// FieldCodec is the shared application boundary. Binding and lookup use
// trusted logical identities supplied by the calling adapter.
type FieldCodec interface {
	CheckPolicy(ctx context.Context, policy string, searchable bool) error
	SealField(ctx context.Context, policy string, binding, plaintext []byte) ([]byte, error)
	OpenField(ctx context.Context, policy string, binding, envelope []byte) ([]byte, error)
	IndexField(ctx context.Context, policy string, lookup []byte) ([]byte, error)
}

// Policy grants an application permission to request a named provider policy.
// Searchable permits exact equality only.
type Policy struct {
	Name       string
	Searchable bool
}

// Config requires a provider, a positive timeout and at least one named policy.
type Config struct {
	Provider        Provider
	ProviderTimeout time.Duration
	Policies        []Policy
}

// Engine is safe for concurrent use. Use the pointer returned by New.
type Engine struct {
	provider Provider
	timeout  time.Duration
	policies map[string]Policy
	closed   atomic.Bool
}

var _ FieldCodec = (*Engine)(nil)

// New snapshots the policy allowlist without contacting the provider.
// The application owns both the engine and the provider.
func New(cfg Config) (*Engine, error) {
	if isNil(cfg.Provider) || cfg.ProviderTimeout <= 0 || len(cfg.Policies) == 0 {
		return nil, ErrConfig
	}
	policies := make(map[string]Policy, len(cfg.Policies))
	for _, p := range cfg.Policies {
		if p.Name == "" || len(p.Name) > 255 || !utf8.ValidString(p.Name) || strings.IndexFunc(p.Name, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) >= 0 {
			return nil, ErrConfig
		}
		if _, exists := policies[p.Name]; exists {
			return nil, ErrConfig
		}
		policies[p.Name] = p
	}
	return &Engine{provider: cfg.Provider, timeout: cfg.ProviderTimeout, policies: policies}, nil
}

func isNil(p any) bool {
	v := reflect.ValueOf(p)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// Close is idempotent. It rejects new calls and never closes the provider.
// The owner must cancel and drain in-flight calls before releasing the provider.
func (e *Engine) Close() error {
	if e != nil {
		e.closed.Store(true)
	}
	return nil
}

func (e *Engine) ready(ctx context.Context) error {
	if e == nil || e.provider == nil || ctx == nil {
		return ErrConfig
	}
	if e.closed.Load() {
		return ErrClosed
	}
	return ctx.Err()
}

// CheckPolicy checks write and read capability, plus index support when
// requested. It never acquires key material. Provider calls have the earlier
// of the caller's deadline and the configured timeout.
func (e *Engine) CheckPolicy(ctx context.Context, policy string, searchable bool) error {
	if err := e.ready(ctx); err != nil {
		return err
	}
	p, ok := e.policies[policy]
	if !ok {
		return ErrConfig
	}
	if searchable && !p.Searchable {
		return ErrUnsupported
	}
	call, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	caps, err := e.provider.Capabilities(call, policy)
	if err = e.checkCall(ctx, call, err); err != nil {
		return err
	}
	if !caps.Seal || !caps.Open || searchable && !caps.Index {
		return ErrUnsupported
	}
	return nil
}

func providerError(err error) error {
	for _, category := range []error{ErrConfig, ErrUnsupported, ErrDenied, ErrConflict} {
		if errors.Is(err, category) {
			return category
		}
	}
	return ErrProviderUnavailable
}
