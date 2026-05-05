package crypto

// EnvelopeBlob is the on-the-wire representation of an envelope-encrypted
// payload. The DEK that protected the data is itself encrypted by a KEK
// (which lives only inside the KMS) and stored next to the ciphertext.
//
// Storing WrappedDEK alongside Ciphertext is what makes the service
// stateless: every blob is self-describing and can be decrypted given
// access to the KMS that holds the corresponding KEK — the BYOE service
// itself never persists DEKs.
type EnvelopeBlob struct {
	// KEKID identifies the master key used to wrap the DEK (e.g. a
	// HashiCorp Vault Transit key name, an AWS KMS ARN, etc).
	KEKID string `json:"kek_id"`

	// KEKVersion lets the service support seamless KEK rotation: old
	// blobs can still be unwrapped by their original key version while
	// new blobs use the latest.
	KEKVersion int `json:"kek_version"`

	// WrappedDEK is the DEK encrypted by the KEK inside the KMS. Without
	// this field the ciphertext is permanently undecryptable — even by
	// the BYOE service.
	WrappedDEK []byte `json:"wrapped_dek"`

	// Algorithm is the AEAD used over the plaintext.
	Algorithm Algorithm `json:"algorithm"`

	// Nonce is the AEAD nonce. Stored explicitly rather than prefixed.
	Nonce []byte `json:"nonce"`

	// Ciphertext is the AEAD output (includes the 16-byte tag).
	Ciphertext []byte `json:"ciphertext"`

	// AAD is the additional-authenticated-data echoed back so the
	// caller can verify what was bound to this blob.
	AAD []byte `json:"aad,omitempty"`
}
