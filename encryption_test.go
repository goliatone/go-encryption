package encryption_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/goliatone/go-encryption"
)

type clock struct{ now time.Time }
type syntheticProvider struct {
	clock        *clock
	until        time.Time
	capabilities encryption.Capabilities
	err          error
	checks       int
	calls        int
	deadline     time.Time
	onCheck      func(context.Context)
}

func synthetic() *syntheticProvider {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	return &syntheticProvider{
		clock: &clock{now: now}, until: now.Add(time.Hour),
		capabilities: encryption.Capabilities{Seal: true, Open: true, Index: true},
	}
}

func (p *syntheticProvider) Capabilities(ctx context.Context, name string) (encryption.Capabilities, error) {
	p.checks++
	p.deadline, _ = ctx.Deadline()
	if p.onCheck != nil {
		p.onCheck(ctx)
	}
	if name != "identity" || !p.clock.now.Before(p.until) {
		return encryption.Capabilities{}, encryption.ErrDenied
	}
	return p.capabilities, p.err
}

// The policy check must not acquire a lease, even for a supported policy.
func (p *syntheticProvider) Acquire(context.Context, encryption.KeyRequest) (encryption.Lease, error) {
	p.calls++
	return nil, encryption.ErrUnsupported
}

func config(p encryption.Provider) encryption.Config {
	return encryption.Config{Provider: p, ProviderTimeout: time.Second,
		Policies: []encryption.Policy{{Name: "identity", Searchable: true}}}
}

func engine(t *testing.T, cfg encryption.Config) *encryption.Engine {
	t.Helper()
	e, err := encryption.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func TestConfiguration(t *testing.T) {
	p := synthetic()
	var typedNil *syntheticProvider
	for name, change := range map[string]func(*encryption.Config){
		"absent provider":    func(c *encryption.Config) { c.Provider = nil },
		"typed nil provider": func(c *encryption.Config) { c.Provider = typedNil },
		"missing policy":     func(c *encryption.Config) { c.Policies = nil },
		"empty name":         func(c *encryption.Config) { c.Policies[0].Name = "" },
		"space":              func(c *encryption.Config) { c.Policies[0].Name = " identity" },
		"duplicate":          func(c *encryption.Config) { c.Policies = append(c.Policies, encryption.Policy{Name: "identity"}) },
		"no bound":           func(c *encryption.Config) { c.ProviderTimeout = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config(p)
			change(&cfg)
			if e, err := encryption.New(cfg); !errors.Is(err, encryption.ErrConfig) || e != nil {
				t.Fatalf("unexpected engine or error: %v", err)
			}
		})
	}
	if p.checks != 0 || p.calls != 0 {
		t.Fatal("configuration called provider")
	}
}

func TestPolicy(t *testing.T) {
	ctx := t.Context()
	p := synthetic()
	cfg := config(p)
	e := engine(t, cfg)
	cfg.Policies[0].Searchable = false
	plain := engine(t, cfg)
	if err := e.CheckPolicy(ctx, "unknown", false); !errors.Is(err, encryption.ErrConfig) {
		t.Fatal(err)
	}
	if err := plain.CheckPolicy(ctx, "identity", true); !errors.Is(err, encryption.ErrUnsupported) {
		t.Fatal(err)
	}
	if p.checks != 0 {
		t.Fatal("local rejection reached provider")
	}
	start := time.Now()
	if err := e.CheckPolicy(ctx, "identity", true); err != nil {
		t.Fatal(err)
	}
	if p.checks != 1 || p.deadline.Before(start) || p.deadline.After(time.Now().Add(cfg.ProviderTimeout)) {
		t.Fatal("provider deadline")
	}
	for _, caps := range []encryption.Capabilities{
		{Open: true, Index: true}, {Seal: true, Index: true}, {Seal: true, Open: true},
	} {
		p.capabilities = caps
		if err := e.CheckPolicy(ctx, "identity", true); !errors.Is(err, encryption.ErrUnsupported) {
			t.Fatal(err)
		}
	}
	if err := plain.CheckPolicy(ctx, "identity", false); err != nil {
		t.Fatal(err)
	}
	p.clock.now = p.until
	if err := plain.CheckPolicy(ctx, "identity", false); !errors.Is(err, encryption.ErrDenied) {
		t.Fatal(err)
	}
	if p.calls != 0 {
		t.Fatal("readiness requested key material")
	}
}

func TestProviderFailures(t *testing.T) {
	p := synthetic()
	e := engine(t, config(p))
	for _, tc := range []struct{ cause, want error }{
		{errors.New("private detail"), encryption.ErrProviderUnavailable},
		{fmt.Errorf("private detail: %w", encryption.ErrDenied), encryption.ErrDenied},
		{fmt.Errorf("private detail: %w", encryption.ErrUnsupported), encryption.ErrUnsupported},
	} {
		p.err = tc.cause
		if err := e.CheckPolicy(t.Context(), "identity", true); !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
			t.Fatal("unexpected public error")
		}
	}
}

func TestCancellationAndOwnership(t *testing.T) {
	p := synthetic()
	cfg := config(p)
	cfg.ProviderTimeout = time.Hour
	e := engine(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.CheckPolicy(ctx, "identity", true); !errors.Is(err, context.Canceled) || p.checks != 0 {
		t.Fatal("pre-cancel")
	}
	short, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	deadline, _ := short.Deadline()
	p.onCheck = func(context.Context) { stop() }
	if err := e.CheckPolicy(short, "identity", false); !errors.Is(err, context.Canceled) || !p.deadline.Equal(deadline) {
		t.Fatal("caller cancellation or deadline lost")
	}
	p.onCheck = func(ctx context.Context) { <-ctx.Done() }
	cfg.ProviderTimeout = time.Millisecond
	bounded := engine(t, cfg)
	if err := bounded.CheckPolicy(t.Context(), "identity", true); !errors.Is(err, encryption.ErrProviderUnavailable) {
		t.Fatal(err)
	}
	p.onCheck = nil
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckPolicy(t.Context(), "identity", false); !errors.Is(err, encryption.ErrClosed) {
		t.Fatal(err)
	}
	if err := bounded.CheckPolicy(t.Context(), "identity", true); err != nil {
		t.Fatal("borrowed provider was closed")
	}
}

func TestDataOperationsFailClosed(t *testing.T) {
	p := synthetic()
	e := engine(t, config(p))
	ctx := t.Context()
	in := []byte("synthetic")
	if out, err := e.SealField(ctx, "identity", nil, in); out != nil || !errors.Is(err, encryption.ErrConfig) {
		t.Fatal("missing binding")
	}
	if out, err := e.OpenField(ctx, "identity", binding(t), in); out != nil || !errors.Is(err, encryption.ErrInvalidData) {
		t.Fatal("plaintext fallback")
	}
	if out, err := e.IndexField(ctx, "identity", in); out != nil || !errors.Is(err, encryption.ErrConfig) {
		t.Fatal("unexpected index")
	}
	if p.checks != 0 || p.calls != 0 {
		t.Fatal("malformed input contacted provider")
	}
	if out, err := e.SealField(ctx, "identity", binding(t), in); out != nil || !errors.Is(err, encryption.ErrUnsupported) || p.calls != 1 {
		t.Fatal("unsupported provider")
	}
}
