package crypto

// Encryptor is a thin convenience wrapper that defaults to
// XChaCha20-Poly1305. New code should call NewAEAD directly with an
// explicit algorithm; this type is kept so that older call sites in the
// service compile unchanged.
type Encryptor struct {
	aead AEAD
}

// NewEncryptor returns an Encryptor backed by XChaCha20-Poly1305.
func NewEncryptor() *Encryptor {
	a, _ := NewAEAD(AlgXChaCha20Poly1305)
	return &Encryptor{aead: a}
}

// NewEncryptorFor returns an Encryptor for the requested algorithm.
func NewEncryptorFor(alg Algorithm) (*Encryptor, error) {
	a, err := NewAEAD(alg)
	if err != nil {
		return nil, err
	}
	return &Encryptor{aead: a}, nil
}

func (e *Encryptor) Algorithm() Algorithm { return e.aead.Algorithm() }
func (e *Encryptor) KeySize() int         { return e.aead.KeySize() }
func (e *Encryptor) NonceSize() int       { return e.aead.NonceSize() }

// Encrypt returns (ciphertext, nonce, error). The nonce is returned
// separately so the caller stores it as metadata rather than splicing it
// into the ciphertext blob — keeping the wire format explicit avoids the
// classic "is the nonce prefixed?" ambiguity.
func (e *Encryptor) Encrypt(plaintext, key, aad []byte) ([]byte, []byte, error) {
	return e.aead.Seal(plaintext, key, aad)
}

// Decrypt verifies the AEAD tag and returns the plaintext. The caller
// must pass exactly the nonce and AAD produced at encryption time;
// any tampering returns ErrAuthFailed.
func (e *Encryptor) Decrypt(ciphertext, nonce, key, aad []byte) ([]byte, error) {
	return e.aead.Open(ciphertext, nonce, key, aad)
}
