package crypto

import (
	"encoding/binary"
	"errors"
	"io"
)

// Stream encryption layout
//
// We use a chunked AEAD format so a 50 GB file does not have to fit in
// memory. Each chunk is sealed independently with the same DEK but a
// distinct nonce derived from a random per-stream prefix and a 32-bit
// counter. The last chunk has its high counter bit set to "1" — this
// prevents a truncation attacker from chopping off the end of the file
// without detection (see the "STREAM" construction by Hoang/Reyhanitabar).
//
//   header  = magic(4) || alg(1) || chunkSize(4) || noncePrefix(N-5)
//   chunk_i = len(4) || ciphertext_i(includes 16B tag)
//
// The header is bound to every chunk via AAD so that swapping headers
// also fails authentication.

const (
	streamMagic        uint32 = 0x42594F45 // "BYOE"
	streamHeaderAlgPos        = 4
	streamFinalFlag    byte   = 0x01

	defaultStreamChunkSize = 64 * 1024 // 64 KiB plaintext per chunk
)

// StreamChunkSize returns the configured plaintext chunk size in bytes.
func StreamChunkSize() int { return defaultStreamChunkSize }

// EncryptStream reads plaintext from src and writes the framed
// ciphertext to dst. The DEK is consumed and zeroed by this function —
// callers should not reuse the slice afterwards.
func EncryptStream(dst io.Writer, src io.Reader, alg Algorithm, dek, aad []byte) error {
	defer Zero(dek)

	aead, err := NewAEAD(alg)
	if err != nil {
		return err
	}
	if len(dek) != aead.KeySize() {
		return ErrInvalidKeyLength
	}

	noncePrefixLen := aead.NonceSize() - 5 // last 4 bytes = counter, 1 byte = final flag
	if noncePrefixLen < 0 {
		return errors.New("crypto: nonce too small for streaming")
	}
	prefix, err := randomNonce(noncePrefixLen)
	if err != nil {
		return err
	}

	header := make([]byte, 0, 9+noncePrefixLen)
	header = binary.BigEndian.AppendUint32(header, streamMagic)
	header = append(header, byte(algCode(alg)))
	header = binary.BigEndian.AppendUint32(header, uint32(defaultStreamChunkSize))
	header = append(header, prefix...)
	if _, err := dst.Write(header); err != nil {
		return err
	}

	// AAD bound to every chunk = user AAD || header. This binds the
	// algorithm choice and chunk size to the ciphertext.
	chunkAAD := append([]byte(nil), aad...)
	chunkAAD = append(chunkAAD, header...)

	buf := make([]byte, defaultStreamChunkSize)
	var counter uint32
	for {
		n, rerr := io.ReadFull(src, buf)
		eof := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !eof {
			return rerr
		}
		isFinal := eof
		nonce := buildStreamNonce(prefix, counter, isFinal, aead.NonceSize())
		ct, _, err := sealWithNonce(aead, buf[:n], dek, chunkAAD, nonce)
		if err != nil {
			return err
		}
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
		if _, err := dst.Write(lenBuf[:]); err != nil {
			return err
		}
		if _, err := dst.Write(ct); err != nil {
			return err
		}
		counter++
		if isFinal {
			return nil
		}
	}
}

// DecryptStream reverses EncryptStream. It refuses to emit the final
// chunk's plaintext until it has actually been authenticated, and the
// truncation flag guarantees we cannot silently stop early.
func DecryptStream(dst io.Writer, src io.Reader, dek, aad []byte) error {
	defer Zero(dek)

	hdrFixed := make([]byte, 9)
	if _, err := io.ReadFull(src, hdrFixed); err != nil {
		return err
	}
	if magic := binary.BigEndian.Uint32(hdrFixed[:4]); magic != streamMagic {
		return errors.New("crypto: bad stream magic")
	}
	alg, ok := codeAlg(hdrFixed[4])
	if !ok {
		return ErrUnknownAlgorithm
	}
	aead, err := NewAEAD(alg)
	if err != nil {
		return err
	}
	if len(dek) != aead.KeySize() {
		return ErrInvalidKeyLength
	}
	noncePrefixLen := aead.NonceSize() - 5
	prefix := make([]byte, noncePrefixLen)
	if _, err := io.ReadFull(src, prefix); err != nil {
		return err
	}

	header := append([]byte(nil), hdrFixed...)
	header = append(header, prefix...)
	chunkAAD := append([]byte(nil), aad...)
	chunkAAD = append(chunkAAD, header...)

	var counter uint32
	for {
		var lenBuf [4]byte
		_, err := io.ReadFull(src, lenBuf[:])
		if err == io.EOF {
			return errors.New("crypto: stream truncated before final chunk")
		}
		if err != nil {
			return err
		}
		ctLen := binary.BigEndian.Uint32(lenBuf[:])
		if ctLen > uint32(defaultStreamChunkSize)+64 { // + AEAD tag + slack
			return errors.New("crypto: chunk length exceeds limit")
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(src, ct); err != nil {
			return err
		}

		// We don't yet know if this is the final chunk — try non-final
		// first, then final. The wrong-flag attempt fails auth and is
		// indistinguishable timing-wise (constant-time tag check inside
		// crypto/cipher).
		nonceA := buildStreamNonce(prefix, counter, false, aead.NonceSize())
		pt, err := aead.Open(ct, nonceA, dek, chunkAAD)
		final := false
		if err != nil {
			nonceB := buildStreamNonce(prefix, counter, true, aead.NonceSize())
			pt, err = aead.Open(ct, nonceB, dek, chunkAAD)
			if err != nil {
				return ErrAuthFailed
			}
			final = true
		}
		if _, err := dst.Write(pt); err != nil {
			return err
		}
		counter++
		if final {
			return nil
		}
	}
}

func buildStreamNonce(prefix []byte, counter uint32, final bool, total int) []byte {
	out := make([]byte, total)
	copy(out, prefix)
	binary.BigEndian.PutUint32(out[len(prefix):], counter)
	if final {
		out[total-1] = streamFinalFlag
	}
	return out
}

// sealWithNonce performs an AEAD seal with a caller-supplied nonce.
// We need this for streaming because the nonce is derived from a
// counter — the regular Seal generates its own nonce.
func sealWithNonce(a AEAD, plaintext, key, aad, nonce []byte) ([]byte, []byte, error) {
	switch a.Algorithm() {
	case AlgXChaCha20Poly1305:
		return sealXChaChaNonced(plaintext, key, aad, nonce)
	case AlgAES256GCM:
		return sealAESGCMNonced(plaintext, key, aad, nonce)
	default:
		return nil, nil, ErrUnknownAlgorithm
	}
}

func algCode(a Algorithm) byte {
	switch a {
	case AlgXChaCha20Poly1305:
		return 1
	case AlgAES256GCM:
		return 2
	}
	return 0
}

func codeAlg(c byte) (Algorithm, bool) {
	switch c {
	case 1:
		return AlgXChaCha20Poly1305, true
	case 2:
		return AlgAES256GCM, true
	}
	return "", false
}
