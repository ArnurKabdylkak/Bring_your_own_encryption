package core

import (
	"context"
	"errors"
	"time"

	"byoe-service/internal/crypto"
	"byoe-service/internal/domain"
	"byoe-service/internal/kms"
)

// BYOEService implements the encryption flow described in the BYOE
// concept paper:
//
//   1. The client sends plaintext + a KEK identifier.
//   2. The service generates a fresh DEK (data-encryption key) entirely
//      inside its trusted encryption domain.
//   3. The service encrypts the plaintext under the DEK using an AEAD.
//   4. The service asks the KMS to wrap the DEK with the named KEK. The
//      KEK never enters the service's address space — only the wrapped
//      DEK comes back.
//   5. The service returns (ciphertext, wrapped DEK, metadata) to the
//      client. It keeps no persistent state.
//
// Decryption reverses the process: the client presents the envelope,
// the KMS unwraps the DEK, the service opens the AEAD, and immediately
// zeroes the DEK from memory.
type BYOEService struct {
	kms kms.KeyManager
}

func NewBYOEService(km kms.KeyManager) *BYOEService {
	return &BYOEService{kms: km}
}

func (s *BYOEService) Encrypt(ctx context.Context, req *domain.EncryptRequest) (*domain.EncryptResponse, error) {
	if req == nil || req.KEKID == "" {
		return nil, errors.New("kek_id is required")
	}
	alg := crypto.Algorithm(req.Algorithm)
	if alg == "" {
		alg = crypto.AlgXChaCha20Poly1305
	}
	aead, err := crypto.NewAEAD(alg)
	if err != nil {
		return nil, err
	}

	// Step 1: get a fresh DEK + its wrapped form from the KMS in one call.
	dek, wrapped, err := s.kms.GenerateDataKey(ctx, req.KEKID, aead.KeySize())
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek) // DEK must not outlive the request

	// Step 2: encrypt under the DEK.
	ct, nonce, err := aead.Seal(req.Plaintext, dek, req.AAD)
	if err != nil {
		return nil, err
	}

	return &domain.EncryptResponse{
		Ciphertext: ct,
		Nonce:      nonce,
		WrappedDEK: wrapped.Ciphertext,
		KEKID:      wrapped.KEKID,
		KEKVersion: wrapped.KEKVersion,
		Algorithm:  string(alg),
		AAD:        req.AAD,
		CreatedAt:  time.Now().UTC(),
	}, nil
}

func (s *BYOEService) Decrypt(ctx context.Context, req *domain.DecryptRequest) (*domain.DecryptResponse, error) {
	if req == nil || req.KEKID == "" {
		return nil, errors.New("kek_id is required")
	}
	alg := crypto.Algorithm(req.Algorithm)
	if alg == "" {
		alg = crypto.AlgXChaCha20Poly1305
	}
	aead, err := crypto.NewAEAD(alg)
	if err != nil {
		return nil, err
	}

	dek, err := s.kms.Unwrap(ctx, &kms.WrappedKey{
		KEKID:      req.KEKID,
		KEKVersion: req.KEKVersion,
		Ciphertext: req.WrappedDEK,
	})
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)

	pt, err := aead.Open(req.Ciphertext, req.Nonce, dek, req.AAD)
	if err != nil {
		return nil, err
	}
	return &domain.DecryptResponse{Plaintext: pt}, nil
}

// Health reports the readiness of the underlying KMS — the most common
// upstream failure mode.
func (s *BYOEService) Health(ctx context.Context) error {
	return s.kms.HealthCheck(ctx)
}
