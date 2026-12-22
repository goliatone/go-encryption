# Field storage format v1

The module writes and reads format 1, suite 1. Unknown versions and suites fail closed. There is no plaintext fallback. The engine accepts at most 1,048,576 encoded bytes per value and 1,052,672 bytes per input envelope. A field's declared maximum can lower the value limit. Both limits apply on reads.

Integers are unsigned and big-endian. A short string is a one-byte length followed by 1–255 bytes. Literal names denote ASCII bytes without quotes or terminators.

## Envelope

| Order | Bytes | Contents |
| --- | --- | --- |
| 1 | 4 | ASCII GOFE |
| 2 | 1 | Format 1 |
| 3 | 1 | Suite 1, AES-256-GCM |
| 4 | 1 + n | Short opaque key-set ID with n between 1 and 64 |
| 5 | 4 | Nonzero key version |
| 6 | 12 | Random nonce |
| 7 | Variable | Ciphertext of the encoded value, possibly empty |
| 8 | 16 | Authentication tag |

The header spans rows 1–5. Treat its key reference as a hint within the expected policy. [Go's randomized GCM helper](https://pkg.go.dev/crypto/cipher@go1.24.0#NewGCMWithRandomNonce) supplies rows 6–8 together. Pass a nil nonce on both operations. The encoded value length is the input length minus the header length and 28.

## Associated data

Concatenate the following without padding or separators.

1. Short `field`, then short expected policy.
2. Tuple version byte 1, short security namespace, short logical model ID and short logical field ID.
3. Serializer byte and row identity.
4. Entire header, exactly as stored.

`Binding.MarshalBinary` supplies steps 2 and 3. Use trusted logical IDs independent of physical names. Row kind 1 carries a nonzero 16-byte UUID. Kind 2 carries a one-byte count of 2–8 ordered parts. Each part starts with byte 1 for a short byte string or byte 2 for an eight-byte integer. Changing bound identities requires authenticated migration.

## Encoded values

| Serializer byte | Accepted values | Plaintext |
| --- | --- | --- |
| 1 | string, *string, sql.NullString | Exact string bytes |
| 2 | []byte | Unchanged bytes, including non-nil empty |
| 3 | json.RawMessage | Valid JSON with original whitespace and spelling |
| 4 | time.Time, *time.Time | Canonical RFC3339Nano, years 0000–9999 |

Use UTC with Z or an unnamed nonzero fixed offset in whole minutes under 24 hours. Named locations and monotonic readings are rejected. A nil pointer, nil slice or invalid sql.NullString maps to SQL NULL outside the envelope. JSON `null`, the zero time and present empty strings have envelopes. Omission has no storage representation.

## Equality column

Use a separate 32-byte index key and the full 32-byte HMAC-SHA-256 result. Compose the input in order.

1. Short `index`, then short expected policy.
2. Tuple version byte 1, short lookup namespace, short logical model ID and short logical field ID.
3. Short `exact.v1`, four-byte length and unchanged string bytes.

Exclude row identity. Preserve leading zeroes, case and whitespace. Write both columns atomically. For searchable fields, require paired NULLs or a matching index. Verify with [hmac.Equal](https://pkg.go.dev/crypto/hmac#Equal) after authenticated decoding.

## Read compatibility

[Read vectors](vectors_test.go) use synthetic keys with first byte 1 for data and 9 for indexing, followed by 31 zero bytes. The key set is `set`, version 1. The policy is `identity`, namespace `site-A` and model `patient.v1`. The MRN records use UUID `01900000-0000-7000-8000-000000000001` and composite (text `site-A`, integer 12). Both hold `0012a` and share an exact index. The earlier [TestReadV1](envelope_test.go) remains a separate input.

Keep existing literals on upgrades. Add vectors and an explicit reader for any new format. Fresh writes are randomized. Run the checks with the chosen Go binary on PATH.

```sh
export GOWORK=off GOTOOLCHAIN=local
go test -mod=readonly -count=1 ./...
go test -mod=readonly -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzOpenField$' -parallel 2 -fuzztime 15s .
```
