package encryption

import (
	"context"
	"time"
)

// Capabilities describes what the provider can currently supply for one policy.
// It grants no authority to use a particular key.
type Capabilities struct {
	Seal  bool
	Open  bool
	Index bool
}

// Purpose separates current writes, historical reads and equality lookups.
type Purpose uint8

const (
	PurposeSeal Purpose = iota + 1
	PurposeOpen
	PurposeIndex
)

// KeyRef identifies an opaque provider key set and a version within it.
// SetID contains 1 to 64 bytes. Version zero is reserved.
type KeyRef struct {
	SetID   string
	Version uint32
}

// KeyRequest selects a use within a trusted policy. Only PurposeOpen supplies
// a Ref. For sealing and indexing the provider selects the current key.
type KeyRequest struct {
	Policy  string
	Purpose Purpose
	Ref     KeyRef
}

// Provider is borrowed from the application. It must be safe for concurrent
// use, honor cancellation and enforce the policy's authorized read versions.
// Index keys must be independent of data keys. Capabilities must not lease
// keys or consume write quota. A successful Acquire transfers one lease to
// the caller. Release every non-nil lease, even on error or cancellation.
type Provider interface {
	Capabilities(ctx context.Context, policy string) (Capabilities, error)
	Acquire(ctx context.Context, request KeyRequest) (Lease, error)
}

// Lease is for one operation. Ref and the 32 key bytes are stable until
// Release. Only ReserveSeal may block on I/O. The provider owns the returned bytes. They
// must not be retained, modified or logged. Release ends access. Expired or
// revoked leases cannot be used or extended by the caller.
type Lease interface {
	Ref() KeyRef
	ExpiresAt() time.Time
	Revoked() bool
	Bytes() []byte

	// ReserveSeal consumes one durable use before sealing. It must reject other
	// purposes and account for the actual key across replicas and policy aliases.
	// Count every reservation against a lifetime ceiling of 2^32 per actual
	// AES key, including aliases, rewraps and restored replicas. Never refund.
	ReserveSeal(ctx context.Context) error
	Release()
}
