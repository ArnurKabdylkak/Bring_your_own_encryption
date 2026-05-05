package crypto

import (
	"crypto/rand"
	"io"
	"runtime"
)

// GenerateDEK produces a fresh data-encryption key for the requested
// algorithm. DEKs are always generated locally inside the trusted
// encryption domain and are wrapped by a KEK before they leave the
// process — they must never be persisted in plaintext.
func GenerateDEK(alg Algorithm) ([]byte, error) {
	a, err := NewAEAD(alg)
	if err != nil {
		return nil, err
	}
	dek := make([]byte, a.KeySize())
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	return dek, nil
}

// Zero overwrites a key buffer with zeros. The Go runtime can move stack
// objects, so this is best-effort; security-critical key material should
// already be allocated on the heap (which is the case for slices returned
// from this package). The runtime.KeepAlive call prevents the compiler
// from optimising away the wipe.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
