# go-encryption

Protect selected fields in a Go store with an application-owned provider. This module requires Go 1.24.0 or later and only the standard library. See [the v1 format](FORMAT.md) for the byte layout and read compatibility.

## Try a round trip

Run the [example](example_test.go) from the module directory with synthetic keys.

```sh
GOWORK=off GOTOOLCHAIN=local go test -count=1 -v -run '^ExampleEngine$' .
```

The example checks that the recovered value matches and that the equality column has 32 bytes. It never prints the value, key, ciphertext or index.

## Connect a store

1. Implement [Provider and Lease](provider.go) outside this module. Configure `encryption.New` with a positive provider timeout and explicit policies. Call `CheckPolicy` at startup for every required use. Independently authorize each acquisition.
2. Derive the namespace and immutable identity from trusted application state. Use `encryption.UUID` or an ordered `encryption.Composite`. Assign the ID before encryption. Keep mutable membership in access checks. Set stable logical model and field IDs, policy and encoded byte limit in `model.Field`.
3. Pass the selected value to `model.Encode`. Write both columns together in the store transaction. Omission preserves both columns. A nullable clear writes paired SQL NULLs. See the [SQL parameter example](model/example_test.go).
4. Reload by expected identity and authorized scope. Verify affected count, scope, revision and stored columns. Use `model.Decode[T]` for the complete record before committing or returning a result. Discard all results on error. The transaction owner handles rollback.
5. For approved string equality, enable `Policy.Searchable` and set `Field.Normalizer` to `encryption.Exact`. Call `Field.Index` with the lookup namespace. Bound the candidate count, decode each candidate and compare the original strings exactly before counting or returning matches. The index exposes repeated values. Missing indexes can hide results.
6. On shutdown call `Close` to reject new engine operations. Cancel and drain outstanding work before releasing the borrowed provider.

## Generate an adopter binding

Use `model.Inspect` to classify a struct by type. An absent tag or `encrypt:"-"` leaves that field ordinary. Use `encrypt:"true"` with a default policy or `encrypt:"true,key=identity,searchable,index=mrn_idx"` for an approved lookup. Map each protected path to its logical ID, column, maximum and optional normalizer in `model.Schema`. Set the dialect's column length limit. Ordinary fields remain visible in storage.

Configure `model.Generator` with the adopter package name and repository import path. Call `Generate` with the domain type and schema. Write the returned source in the adopter package. The mapper expects ID, Group *string and a repository contract with typed selection flags. Reserve Clear, Owner and Callback for selection controls. Supply an identity function for a local composite ID. Call Bind before use to verify the fingerprint and capabilities. Separately check the live schema and migration marker. Regenerate and review mappings after changes.

## Operate the provider

Honor cancellation and the earlier deadline on blocking operations. Resolve active writes, authorized historical reads and independent index keys by policy. Keep keys outside the database. Use stable, time-limited leases. Never log values, keys, index bytes or SQL arguments.

Before every seal, consume a durable reservation against the actual AES key across replicas, aliases, retries, rewraps, restores and backfills. Never refund a reservation. Rotate before the [Go helper's lifetime limit](https://pkg.go.dev/crypto/cipher@go1.24.0#NewGCMWithRandomNonce) of 2³² uses. The test vault has no production durability.

Retain authorized read versions for the backup horizon. Restore provider authority and accounting independently of application data. For a search-key change, coordinate a rebuild from authenticated values under the new key. Ordinary reads reject a stale index. Protect against replay, deletion and rollback at the store layer.
