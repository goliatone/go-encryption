package encryption

import (
	"context"
	"time"

	"github.com/goliatone/go-encryption/internal/wire"
)

func (e *Engine) checkCall(ctx, call context.Context, err error) error {
	if state := e.ready(ctx); state != nil {
		return state
	}
	if call.Err() != nil {
		return ErrProviderUnavailable
	}
	if err != nil {
		return providerError(err)
	}
	return nil
}

func (e *Engine) live(ctx, call context.Context, l Lease) error {
	if err := e.checkCall(ctx, call, nil); err != nil {
		return err
	}
	if l.Revoked() || !time.Now().Before(l.ExpiresAt()) {
		return ErrDenied
	}
	return nil
}

func (e *Engine) authorize(ctx context.Context, policy string) error {
	if err := e.ready(ctx); err != nil {
		return err
	}
	if _, ok := e.policies[policy]; !ok {
		return ErrConfig
	}
	return nil
}

// use borrows exactly one lease. The provider is the authority for the
// active version and the durable quota. There are no local retries or refunds.
func (e *Engine) use(ctx context.Context, r KeyRequest, fn func(KeyRef, []byte) ([]byte, error)) ([]byte, error) {
	call, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	lease, err := e.provider.Acquire(call, r)
	missing := isNil(lease)
	if !missing {
		defer lease.Release()
	}
	if err = e.checkCall(ctx, call, err); err != nil {
		return nil, err
	}
	if missing {
		return nil, ErrProviderUnavailable
	}
	if err = e.live(ctx, call, lease); err != nil {
		return nil, err
	}
	ref := lease.Ref()
	if !ref.valid() {
		return nil, ErrDenied
	}
	if r.Purpose == PurposeOpen && ref != r.Ref {
		return nil, ErrDenied
	}
	if r.Purpose == PurposeSeal {
		if err = e.checkCall(ctx, call, lease.ReserveSeal(call)); err != nil {
			return nil, err
		}
	}
	if err = e.live(ctx, call, lease); err != nil {
		return nil, err
	}
	key := lease.Bytes()
	if len(key) != 32 {
		return nil, ErrDenied
	}
	if err = e.live(ctx, call, lease); err != nil {
		return nil, err
	}
	out, err := fn(ref, key)
	if state := e.live(ctx, call, lease); state != nil {
		clear(out)
		return nil, state
	}
	return out, err
}

func (r KeyRef) valid() bool {
	return len(r.SetID) > 0 && len(r.SetID) <= wire.MaxSet && r.Version != 0
}
