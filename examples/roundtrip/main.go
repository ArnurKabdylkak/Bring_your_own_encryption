// Roundtrip is the smoke test referenced from the article: encrypt a
// known plaintext through the BYOE service and confirm the envelope
// decrypts back to the original bytes. Anything other than "OK" means
// the practical implementation is broken.
package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"

	"byoe-service/internal/domain"
	"byoe-service/pkg/client"
)

func main() {
	base := os.Getenv("BYOE_URL")
	if base == "" {
		base = "http://localhost:8080"
	}
	c := client.New(base)
	ctx := context.Background()

	plaintext := []byte("BYOE concept — keys never leave the trusted zone")
	aad := []byte("tenant=acme;purpose=demo")

	enc, err := c.Encrypt(ctx, &domain.EncryptRequest{
		Plaintext: plaintext,
		KEKID:     "demo-master",
		AAD:       aad,
	})
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	fmt.Printf("envelope: alg=%s kek=%s v=%d ct=%dB wrapped_dek=%dB\n",
		enc.Algorithm, enc.KEKID, enc.KEKVersion, len(enc.Ciphertext), len(enc.WrappedDEK))

	dec, err := c.Decrypt(ctx, &domain.DecryptRequest{
		Ciphertext: enc.Ciphertext,
		Nonce:      enc.Nonce,
		WrappedDEK: enc.WrappedDEK,
		KEKID:      enc.KEKID,
		KEKVersion: enc.KEKVersion,
		Algorithm:  enc.Algorithm,
		AAD:        enc.AAD,
	})
	if err != nil {
		log.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(dec.Plaintext, plaintext) {
		log.Fatalf("roundtrip mismatch: got %q", dec.Plaintext)
	}
	fmt.Println("OK — round-trip preserved plaintext")
}
