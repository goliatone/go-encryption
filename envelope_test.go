package encryption_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enc "github.com/goliatone/go-encryption"
)

// ledger outlives providers and engines. Identical material intentionally
// shares the same budget even when its policy and version change.
type ledger struct {
	sync.Mutex
	remaining map[[32]byte]uint64
}

type vault struct {
	*ledger
	active             uint32
	keys               map[uint32][32]byte
	acquired, released atomic.Int64
	onAcquire          func(context.Context, *grant) error
	onReserve          func(*grant)
}

func newVault(n uint64) *vault {
	k := [32]byte{1}
	return &vault{active: 1, keys: map[uint32][32]byte{1: k}, ledger: &ledger{remaining: map[[32]byte]uint64{k: n}}}
}

func (*vault) Capabilities(context.Context, string) (enc.Capabilities, error) {
	return enc.Capabilities{Seal: true, Open: true, Index: true}, nil
}
func (v *vault) Acquire(ctx context.Context, r enc.KeyRequest) (enc.Lease, error) {
	ref := enc.KeyRef{SetID: "set", Version: v.active}
	if r.Purpose == enc.PurposeOpen {
		ref = r.Ref
	}
	key, ok := v.keys[ref.Version]
	if r.Purpose == enc.PurposeIndex {
		key = [32]byte{9}
		ref = enc.KeyRef{SetID: "index", Version: 1}
		ok = true
	}
	if !ok || r.Purpose != enc.PurposeIndex && ref.SetID != "set" {
		return nil, enc.ErrDenied
	}
	g := &grant{v: v, ref: ref, key: key[:], purpose: r.Purpose, until: time.Now().Add(time.Hour)}
	v.acquired.Add(1)
	if v.onAcquire != nil {
		return g, v.onAcquire(ctx, g)
	}
	return g, nil
}

type grant struct {
	v       *vault
	ref     enc.KeyRef
	key     []byte
	purpose enc.Purpose
	until   time.Time
	revoked bool
}

func (g *grant) Ref() enc.KeyRef      { return g.ref }
func (g *grant) Bytes() []byte        { return g.key }
func (g *grant) Revoked() bool        { return g.revoked }
func (g *grant) ExpiresAt() time.Time { return g.until }
func (g *grant) Release()             { g.v.released.Add(1) }
func (g *grant) ReserveSeal(ctx context.Context) error {
	g.v.Lock()
	defer g.v.Unlock()
	if ctx.Err() != nil || g.purpose != enc.PurposeSeal || g.v.remaining[[32]byte(g.key)] == 0 {
		return enc.ErrDenied
	}
	g.v.remaining[[32]byte(g.key)]--
	if g.v.onReserve != nil {
		g.v.onReserve(g)
	}
	return nil
}

func sample() enc.Binding {
	return enc.Binding{Namespace: "hospital", Model: "patient.v1", Field: "mrn.v1", Type: enc.String, Row: enc.UUID([16]byte{1, 2, 3})}
}
func binding(t *testing.T) []byte {
	t.Helper()
	b, err := sample().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func seal(t *testing.T, e *enc.Engine, plain []byte) []byte {
	t.Helper()
	data, err := e.SealField(t.Context(), "identity", binding(t), plain)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEnvelope(t *testing.T) {
	ctx := t.Context()
	v := newVault(6)
	cfg := config(v)
	cfg.Policies = append(cfg.Policies, enc.Policy{Name: "alias"})
	e := engine(t, cfg)
	b := binding(t)
	plain := []byte("0012a")
	data := seal(t, e, plain)
	if bytes.Equal(data, seal(t, e, plain)) {
		t.Fatal("repeated envelope")
	}
	for _, value := range [][]byte{{}, plain, make([]byte, enc.MaxField)} {
		out, err := e.OpenField(ctx, "identity", b, seal(t, e, value))
		if err != nil || out == nil || !bytes.Equal(out, value) {
			t.Fatal("round trip", err)
		}
	}
	deny := func(policy string, aad, ciphertext []byte) {
		t.Helper()
		if out, err := e.OpenField(ctx, policy, aad, ciphertext); err == nil || out != nil {
			t.Fatal("substitution accepted")
		}
	}
	deny("alias", b, data)
	for i := range data {
		changed := bytes.Clone(data)
		changed[i] ^= 1
		deny("identity", b, changed)
		deny("identity", b, data[:i])
	}
	for i := range b {
		changed := bytes.Clone(b)
		changed[i] ^= 1
		deny("identity", changed, data)
		deny("identity", b[:i], data)
	}
	before := v.acquired.Load()
	for _, size := range []int{enc.MaxEnvelope, enc.MaxEnvelope + 1} {
		large := make([]byte, size)
		copy(large, data)
		deny("identity", b, large)
	}
	if out, err := e.SealField(ctx, "identity", b, make([]byte, enc.MaxField+1)); out != nil || !errors.Is(err, enc.ErrInvalidData) {
		t.Fatal("size cap")
	}
	if v.acquired.Load() != before || v.released.Load() != before {
		t.Fatal("provider access or leak")
	}
}

func TestRotationAndRestart(t *testing.T) {
	v := newVault(1)
	data := seal(t, engine(t, config(v)), []byte("old"))
	next := newVault(0)
	next.ledger = v.ledger
	next.keys[2] = [32]byte{2}
	next.remaining[next.keys[2]] = 1
	next.active = 2
	e := engine(t, config(next))
	current := seal(t, e, []byte("new"))
	read := func(data []byte, want string) {
		t.Helper()
		out, err := e.OpenField(t.Context(), "identity", binding(t), data)
		if err != nil || string(out) != want {
			t.Fatal("recovery", err)
		}
	}
	read(data, "old")
	read(current, "new")
	delete(next.keys, 1)
	if out, err := e.OpenField(t.Context(), "identity", binding(t), data); out != nil || !errors.Is(err, enc.ErrDenied) {
		t.Fatal("retired version")
	}
	next.keys[1] = v.keys[1]
	read(data, "old")
	next.onAcquire = func(_ context.Context, g *grant) error { g.ref.Version++; return nil }
	if out, err := e.OpenField(t.Context(), "identity", binding(t), data); out != nil || !errors.Is(err, enc.ErrDenied) {
		t.Fatal("wrong lease")
	}
}

func TestQuota(t *testing.T) {
	v := newVault(7)
	w := newVault(7)
	w.ledger = v.ledger
	w.keys[2] = v.keys[1]
	w.active = 2
	cfg := config(w)
	cfg.Policies[0].Name = "alias"
	engines := []*enc.Engine{engine(t, config(v)), engine(t, cfg)}
	var successes atomic.Int64
	var group sync.WaitGroup
	b := binding(t)
	for i := range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			out, err := engines[i%2].SealField(t.Context(), []string{"identity", "alias"}[i%2], b, nil)
			if err == nil && len(out) > 0 {
				successes.Add(1)
			} else if out != nil || !errors.Is(err, enc.ErrDenied) {
				t.Error("unsafe failure")
			}
		}()
	}
	group.Wait()
	if successes.Load() != 7 || v.released.Load()+w.released.Load() != 32 {
		t.Fatal("quota or leak")
	}
	restarted := newVault(7)
	restarted.ledger = v.ledger
	if out, err := engine(t, config(restarted)).SealField(t.Context(), "identity", b, nil); out != nil || !errors.Is(err, enc.ErrDenied) {
		t.Fatal("restart refunded budget")
	}
}

func TestLeaseFailures(t *testing.T) {
	v := newVault(2)
	cfg := config(v)
	cfg.ProviderTimeout = 10 * time.Millisecond
	e := engine(t, cfg)
	b := binding(t)
	fail := func(ctx context.Context, want error) {
		t.Helper()
		out, err := e.SealField(ctx, "identity", b, nil)
		if out != nil || !errors.Is(err, want) || v.released.Load() != v.acquired.Load() {
			t.Fatal("unexpected result", err)
		}
	}
	for _, modify := range []func(*grant){
		func(g *grant) { g.until = time.Now().Add(-time.Second) },
		func(g *grant) { g.revoked = true },
		func(g *grant) { g.ref.Version = 0 },
		func(g *grant) { g.ref.SetID = string(make([]byte, 65)) },
	} {
		v.onAcquire = func(_ context.Context, g *grant) error { modify(g); return nil }
		fail(t.Context(), enc.ErrDenied)
	}
	v.onAcquire = func(context.Context, *grant) error { return errors.New("sensitive") }
	fail(t.Context(), enc.ErrProviderUnavailable)
	v.onAcquire = func(ctx context.Context, _ *grant) error { <-ctx.Done(); return nil }
	fail(t.Context(), enc.ErrProviderUnavailable)
	v.onAcquire = nil
	v.onReserve = func(g *grant) { g.revoked = true }
	fail(t.Context(), enc.ErrDenied)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	v.onReserve = func(*grant) { cancel() }
	fail(ctx, context.Canceled)
	v.onReserve = nil
	fail(t.Context(), enc.ErrDenied)
}

// Frozen v1 sample with a synthetic key. Writes always use fresh randomness.
func TestReadV1(t *testing.T) {
	data, err := hex.DecodeString("474f4645010103736574000000012c662415c692f863b2a0c8004069d85a7f7ae3429ac7c504d661780dd5091051a3")
	if err != nil {
		t.Fatal(err)
	}
	e := engine(t, config(newVault(0)))
	out, err := e.OpenField(t.Context(), "identity", binding(t), data)
	if err != nil || string(out) != "0012a" {
		t.Fatal("v1 read", err)
	}
}

func TestAuthenticatedKeyHint(t *testing.T) {
	v := newVault(1)
	v.keys[2] = v.keys[1]
	e := engine(t, config(v))
	data := seal(t, e, []byte("synthetic"))
	// Both versions are authorized and resolve to identical bytes.
	data[6+1+len("set")+3] = 2
	if out, err := e.OpenField(t.Context(), "identity", binding(t), data); out != nil || !errors.Is(err, enc.ErrInvalidData) {
		t.Fatal("key hint substitution")
	}
}
