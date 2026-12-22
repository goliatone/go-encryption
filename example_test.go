package encryption_test

import (
	"context"
	"fmt"
	"time"

	enc "github.com/goliatone/go-encryption"
	"github.com/goliatone/go-encryption/model"
)

func ExampleEngine() {
	ctx := context.Background()
	// This test-only provider has one remaining seal reservation.
	provider := newVault(1)
	engine, err := enc.New(enc.Config{
		Provider: provider, ProviderTimeout: time.Second,
		Policies: []enc.Policy{{Name: "identity", Searchable: true}},
	})
	if err != nil {
		panic(err)
	}
	if err = engine.CheckPolicy(ctx, "identity", true); err != nil {
		panic(err)
	}
	f := model.Field{Model: "patient.v1", ID: "mrn.v1", Policy: "identity", Max: 128, Normalizer: enc.Exact}
	id := enc.Composite(enc.TextPart("site-A"), enc.UintPart(12))
	value := "0012a"
	pair, err := model.Encode(ctx, engine, f, "site-A", id, value)
	if err != nil {
		panic(err)
	}
	// In a store, write and reload both columns under the authorized scope.
	got, err := model.Decode[string](ctx, engine, f, "site-A", id, pair)
	if err != nil {
		panic(err)
	}
	fmt.Println(got == value, len(pair.Index))
	if err = engine.Close(); err != nil {
		panic(err)
	}
	// Output: true 32
}
