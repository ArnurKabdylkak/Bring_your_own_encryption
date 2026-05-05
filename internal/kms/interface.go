// Package kms abstracts away the key-management backend. Implementations
// of KeyManager wrap and unwrap data-encryption keys (DEKs) using
// key-encryption keys (KEKs) that never leave the trusted zone — for
// HashiCorp Vault that means the Transit secrets engine, for AWS KMS the
// CMK, for Azure Key Vault a managed HSM key, etc.
//
// The BYOE service is deliberately stateless: it asks the KMS to wrap/
// unwrap on every call. The KMS backend is the only component that ever
// has access to the KEK, which keeps the cryptographic boundary tight.
package kms

import "context"

// WrappedKey is the opaque ciphertext produced by Wrap. It is meaningful
// only to the KMS that produced it, but the BYOE service stores it
// alongside data ciphertext as part of the envelope.
type WrappedKey struct {
	KEKID      string
	KEKVersion int
	Ciphertext []byte
}

// KeyManager is the contract every KMS backend implements. Implementations
// must enforce all access control inside the KMS itself — the BYOE
// service treats the result as authoritative and does not second-guess
// authorisation decisions.
type KeyManager interface {
	// Wrap encrypts a DEK with the named KEK. The returned WrappedKey
	// carries enough information to call Unwrap later, even after KEK
	// rotation.
	Wrap(ctx context.Context, kekID string, dek []byte) (*WrappedKey, error)

	// Unwrap decrypts a previously wrapped DEK. Implementations must
	// support older KEK versions until they are explicitly retired.
	Unwrap(ctx context.Context, wrapped *WrappedKey) (dek []byte, err error)

	// GenerateDataKey is an optimisation: many KMS backends can
	// generate and wrap a DEK in a single call, returning the
	// plaintext DEK and its wrapped form. Backends without that
	// capability can fall back to local generation + Wrap.
	GenerateDataKey(ctx context.Context, kekID string, dekLen int) (dek []byte, wrapped *WrappedKey, err error)

	// RotateKey triggers a KEK rotation in the backend. Old wrapped
	// keys must continue to unwrap.
	RotateKey(ctx context.Context, kekID string) error

	// HealthCheck pings the backend; used by the readiness probe.
	HealthCheck(ctx context.Context) error
}

// Legacy methods kept for compatibility with older skeleton code.
type LegacyKeyManager interface {
	GetDEK(ctx context.Context, keyID string) (key []byte, version int, err error)
}
