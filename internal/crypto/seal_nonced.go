package crypto

import (
	"crypto/aes"
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
)

// sealXChaChaNonced and sealAESGCMNonced are deliberately kept private
// to this package. Higher layers must never pick a nonce themselves —
// they should always go through the AEAD interface, which reserves
// caller-supplied nonces for the streaming construction in stream.go.

func sealXChaChaNonced(plaintext, key, aad, nonce []byte) ([]byte, []byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, nil, ErrInvalidKeyLength
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, nil, ErrInvalidNonce
	}
	return aead.Seal(nil, nonce, plaintext, aad), nonce, nil
}

func sealAESGCMNonced(plaintext, key, aad, nonce []byte) ([]byte, []byte, error) {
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
	if len(nonce) != aead.NonceSize() {
		return nil, nil, ErrInvalidNonce
	}
	return aead.Seal(nil, nonce, plaintext, aad), nonce, nil
}
