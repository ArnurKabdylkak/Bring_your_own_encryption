package kms

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"

	"byoe-service/internal/crypto"
)

// MemoryKMS is an in-process KMS used for tests and local development
// only. KEKs are held in memory and never persisted. DO NOT use this in
// production — it exists so the service can boot in a `make dev`
// environment without a real Vault instance.
type MemoryKMS struct {
	mu   sync.RWMutex
	keys map[string]*memKey
}

type memKey struct {
	versions [][]byte // versions[i] = key bytes for version i+1
}

func NewMemoryKMS() *MemoryKMS {
	return &MemoryKMS{keys: make(map[string]*memKey)}
}

func (m *MemoryKMS) ensure(kekID string) (*memKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[kekID]
	if ok {
		return k, nil
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	k = &memKey{versions: [][]byte{buf}}
	m.keys[kekID] = k
	return k, nil
}

func (m *MemoryKMS) Wrap(ctx context.Context, kekID string, dek []byte) (*WrappedKey, error) {
	k, err := m.ensure(kekID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	version := len(k.versions)
	kek := k.versions[version-1]
	m.mu.RUnlock()

	aead, err := crypto.NewAEAD(crypto.AlgAES256GCM)
	if err != nil {
		return nil, err
	}
	ct, nonce, err := aead.Seal(dek, kek, []byte(kekID))
	if err != nil {
		return nil, err
	}
	// Pack nonce || ct so Unwrap can find the nonce again.
	blob := make([]byte, 0, len(nonce)+len(ct))
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	return &WrappedKey{KEKID: kekID, KEKVersion: version, Ciphertext: blob}, nil
}

func (m *MemoryKMS) Unwrap(ctx context.Context, w *WrappedKey) ([]byte, error) {
	m.mu.RLock()
	k, ok := m.keys[w.KEKID]
	m.mu.RUnlock()
	if !ok || w.KEKVersion < 1 || w.KEKVersion > len(k.versions) {
		return nil, errors.New("kms: unknown KEK version")
	}
	kek := k.versions[w.KEKVersion-1]
	aead, err := crypto.NewAEAD(crypto.AlgAES256GCM)
	if err != nil {
		return nil, err
	}
	if len(w.Ciphertext) < aead.NonceSize() {
		return nil, errors.New("kms: invalid wrapped blob")
	}
	nonce := w.Ciphertext[:aead.NonceSize()]
	ct := w.Ciphertext[aead.NonceSize():]
	return aead.Open(ct, nonce, kek, []byte(w.KEKID))
}

func (m *MemoryKMS) GenerateDataKey(ctx context.Context, kekID string, dekLen int) ([]byte, *WrappedKey, error) {
	dek := make([]byte, dekLen)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, nil, err
	}
	w, err := m.Wrap(ctx, kekID, dek)
	if err != nil {
		return nil, nil, err
	}
	return dek, w, nil
}

func (m *MemoryKMS) RotateKey(ctx context.Context, kekID string) error {
	k, err := m.ensure(kekID)
	if err != nil {
		return err
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return err
	}
	m.mu.Lock()
	k.versions = append(k.versions, buf)
	m.mu.Unlock()
	return nil
}

func (m *MemoryKMS) HealthCheck(ctx context.Context) error { return nil }
