package domain

import "time"

// EncryptRequest is the input to the BYOE encrypt endpoint. KEKID names
// the master key inside the KMS — the BYOE service never sees the KEK
// itself, only its identifier.
type EncryptRequest struct {
	Plaintext []byte `json:"plaintext"`
	KEKID     string `json:"kek_id"`
	AAD       []byte `json:"aad,omitempty"`
	// Algorithm is optional; defaults to xchacha20-poly1305.
	Algorithm string `json:"algorithm,omitempty"`
}

// EncryptResponse carries the envelope blob: the ciphertext, the wrapped
// DEK, and enough metadata for the caller to ask for decryption later.
// The pair (WrappedDEK, KEKID) is what makes the service stateless.
type EncryptResponse struct {
	Ciphertext []byte    `json:"ciphertext"`
	Nonce      []byte    `json:"nonce"`
	WrappedDEK []byte    `json:"wrapped_dek"`
	KEKID      string    `json:"kek_id"`
	KEKVersion int       `json:"kek_version"`
	Algorithm  string    `json:"algorithm"`
	AAD        []byte    `json:"aad,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// DecryptRequest mirrors what EncryptResponse produced.
type DecryptRequest struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	WrappedDEK []byte `json:"wrapped_dek"`
	KEKID      string `json:"kek_id"`
	KEKVersion int    `json:"kek_version"`
	Algorithm  string `json:"algorithm"`
	AAD        []byte `json:"aad,omitempty"`
}

type DecryptResponse struct {
	Plaintext []byte `json:"plaintext"`
}
