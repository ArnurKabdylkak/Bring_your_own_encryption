# BYOE Service — Bring Your Own Encryption

Reference implementation accompanying the BYOE concept paper. The
service demonstrates the central claim of the article: that an
organisation can keep total control of its key material by separating
the **encryption domain** (this service + a KMS) from the **computational
domain** (every other application that handles plaintext only briefly).

## What's implemented

- Envelope encryption (DEK + KEK) with a stateless service
- AEAD primitives: XChaCha20-Poly1305 (default) and AES-256-GCM
- Streaming chunked encryption for large payloads (`internal/crypto/stream.go`)
- KMS abstraction with two backends:
  - in-memory (default — for the experiment, no external deps)
  - HashiCorp Vault Transit (production path)
- HTTP/JSON API (`/v1/encrypt`, `/v1/decrypt`, `/healthz`, `/readyz`)
- Tiny Go client SDK + round-trip example used as the practical check

## Run the experiment

```bash
go mod tidy
go run ./cmd/byoe        # listens on :8080, KMS=memory by default
```

In another shell, run the round-trip example:

```bash
go run ./examples/roundtrip
# expected output: "OK — round-trip preserved plaintext"
```

Or call the API by hand:

```bash
curl -s localhost:8080/v1/encrypt -d '{
  "plaintext": "aGVsbG8=",
  "kek_id": "demo-master"
}' | jq
```

## Switching the KMS backend to Vault

```bash
export BYOE_KMS_BACKEND=vault
export VAULT_ADDR=https://vault.internal:8200
export VAULT_TOKEN=...           # token with transit/encrypt + decrypt
export VAULT_TRANSIT_MOUNT=transit
go run ./cmd/byoe
```

The KEK lives only inside Vault; the BYOE service receives the wrapped
DEK and never sees the master key.

## Layout

```
cmd/byoe/            entrypoint
internal/api/        HTTP server
internal/core/       envelope encryption flow
internal/crypto/     AEAD primitives + streaming
internal/kms/        KeyManager interface, Vault & memory backends
internal/domain/     request/response models
pkg/client/          Go SDK
examples/roundtrip/  smoke test referenced from the paper
```
