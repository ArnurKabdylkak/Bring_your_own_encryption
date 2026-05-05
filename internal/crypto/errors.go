package crypto

import "errors"

var (
	ErrInvalidCiphertext = errors.New("crypto: invalid ciphertext")
	ErrInvalidKeyLength  = errors.New("crypto: invalid key length")
	ErrInvalidNonce      = errors.New("crypto: invalid nonce length")
	ErrUnknownAlgorithm  = errors.New("crypto: unknown algorithm")
	ErrAuthFailed        = errors.New("crypto: authentication failed")
	ErrShortRead         = errors.New("crypto: short read from random source")
)
