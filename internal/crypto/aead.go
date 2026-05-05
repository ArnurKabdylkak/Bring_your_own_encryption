// Package crypto provides authenticated encryption primitives used by the
// BYOE service. The package isolates raw cryptographic operations so the
// rest of the system never touches keys or nonces directly — this is one of
// the cornerstones of the encryption-domain / computational-domain split
// described in the BYOE concept.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Algorithm enumerates AEAD algorithms supported by the service.
// The wire format stores the algorithm in metadata so the decryption path
// is fully self-describing — there is no implicit "current algorithm".
type Algorithm string

const (
	AlgXChaCha20Poly1305 Algorithm = "xchacha20-poly1305"
	AlgAES256GCM         Algorithm = "aes-256-gcm"
)

// AEAD is the contract every authenticated-encryption implementation must
// satisfy. Implementations must:
//   - generate nonces from crypto/rand only (never reuse a nonce per key)
//   - return ciphertext that already includes the authentication tag
//   - run in constant time during tag verification (the underlying primitives do)
type AEAD interface {
	Algorithm() Algorithm
	KeySize() int
	NonceSize() int
	Seal(plaintext, key, aad []byte) (ciphertext, nonce []byte, err error)
	Open(ciphertext, nonce, key, aad []byte) (plaintext []byte, err error)
}

// NewAEAD returns an AEAD implementation for the requested algorithm.
func NewAEAD(alg Algorithm) (AEAD, error) {
	switch alg {
	case AlgXChaCha20Poly1305:
		return xchachaAEAD{}, nil
	case AlgAES256GCM:
		return aesGCMAEAD{}, nil
	default:
		return nil, ErrUnknownAlgorithm
	}
}

// randomNonce fills a fresh nonce of the requested size from crypto/rand.
// We never derive nonces from counters or timestamps — random nonces with
// XChaCha20 (192-bit) make collisions astronomically unlikely, and for
// AES-GCM (96-bit) the service enforces per-key call budgets via the KMS
// rotation policy.
func randomNonce(size int) ([]byte, error) {
	n := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, n); err != nil {
		return nil, err
	}
	return n, nil
}

// ConstantTimeEqual is exposed so higher layers can compare secret-derived
// bytes without leaking timing information.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// ----- XChaCha20-Poly1305 -----

type xchachaAEAD struct{}

func (xchachaAEAD) Algorithm() Algorithm { return AlgXChaCha20Poly1305 }
func (xchachaAEAD) KeySize() int         { return chacha20poly1305.KeySize }
func (xchachaAEAD) NonceSize() int       { return chacha20poly1305.NonceSizeX }

func (xchachaAEAD) Seal(plaintext, key, aad []byte) ([]byte, []byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, nil, ErrInvalidKeyLength
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := randomNonce(aead.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, aad)
	return ct, nonce, nil
}

func (xchachaAEAD) Open(ciphertext, nonce, key, aad []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKeyLength
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, ErrInvalidNonce
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return pt, nil
}

// ----- AES-256-GCM -----

type aesGCMAEAD struct{}

func (aesGCMAEAD) Algorithm() Algorithm { return AlgAES256GCM }
func (aesGCMAEAD) KeySize() int         { return 32 }
func (aesGCMAEAD) NonceSize() int       { return 12 }

func (aesGCMAEAD) Seal(plaintext, key, aad []byte) ([]byte, []byte, error) {
	if len(key) != 32 {
		return nil, nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := randomNonce(aead.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, aad)
	return ct, nonce, nil
}

func (aesGCMAEAD) Open(ciphertext, nonce, key, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeyLength
	}
	if len(nonce) != 12 {
		return nil, ErrInvalidNonce
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return pt, nil
}
