package kms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// VaultConfig configures the Transit-engine-backed KMS.
type VaultConfig struct {
	// Address is the base URL of the Vault server, e.g. https://vault.example.com:8200
	Address string
	// Token is a Vault token with `transit/encrypt`, `transit/decrypt`,
	// and `transit/datakey/plaintext` capabilities on the relevant keys.
	Token string
	// Namespace is the optional Vault Enterprise namespace.
	Namespace string
	// MountPath is the Transit mount, defaulting to "transit".
	MountPath string
	// Timeout for individual HTTP calls.
	Timeout time.Duration
	// HTTPClient is used as-is when set (caller can wire in mTLS,
	// retries, etc). When nil a default client is used.
	HTTPClient *http.Client
}

// VaultKMS implements KeyManager against the Vault Transit engine. We
// deliberately speak the Transit HTTP API directly rather than pulling in
// the full vault/api SDK — it keeps the dependency surface small and
// makes mTLS / custom transports trivial to wire in.
type VaultKMS struct {
	cfg    VaultConfig
	client *http.Client
}

func NewVaultClient(cfg VaultConfig) *VaultKMS {
	if cfg.MountPath == "" {
		cfg.MountPath = "transit"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: cfg.Timeout}
	}
	return &VaultKMS{cfg: cfg, client: hc}
}

// --- KeyManager ---

func (v *VaultKMS) Wrap(ctx context.Context, kekID string, dek []byte) (*WrappedKey, error) {
	body := map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}
	resp, err := v.do(ctx, http.MethodPost, fmt.Sprintf("/v1/%s/encrypt/%s", v.cfg.MountPath, kekID), body)
	if err != nil {
		return nil, err
	}
	ct, _ := resp.Data["ciphertext"].(string)
	if ct == "" {
		return nil, errors.New("vault: empty ciphertext in response")
	}
	version := versionFromVaultCT(ct)
	return &WrappedKey{KEKID: kekID, KEKVersion: version, Ciphertext: []byte(ct)}, nil
}

func (v *VaultKMS) Unwrap(ctx context.Context, w *WrappedKey) ([]byte, error) {
	body := map[string]string{"ciphertext": string(w.Ciphertext)}
	resp, err := v.do(ctx, http.MethodPost, fmt.Sprintf("/v1/%s/decrypt/%s", v.cfg.MountPath, w.KEKID), body)
	if err != nil {
		return nil, err
	}
	ptB64, _ := resp.Data["plaintext"].(string)
	return base64.StdEncoding.DecodeString(ptB64)
}

func (v *VaultKMS) GenerateDataKey(ctx context.Context, kekID string, dekLen int) ([]byte, *WrappedKey, error) {
	// Vault's datakey/plaintext endpoint generates a random AES-256
	// DEK and wraps it in one round-trip. For non-AES sizes we fall
	// back to local generation — but for the common 32-byte case this
	// halves the latency of an encrypt operation.
	if dekLen != 32 {
		dek := make([]byte, dekLen)
		if _, err := io.ReadFull(rand.Reader, dek); err != nil {
			return nil, nil, err
		}
		w, err := v.Wrap(ctx, kekID, dek)
		if err != nil {
			return nil, nil, err
		}
		return dek, w, nil
	}
	resp, err := v.do(ctx, http.MethodPost,
		fmt.Sprintf("/v1/%s/datakey/plaintext/%s", v.cfg.MountPath, kekID), nil)
	if err != nil {
		return nil, nil, err
	}
	ptB64, _ := resp.Data["plaintext"].(string)
	ct, _ := resp.Data["ciphertext"].(string)
	dek, err := base64.StdEncoding.DecodeString(ptB64)
	if err != nil {
		return nil, nil, err
	}
	return dek, &WrappedKey{
		KEKID:      kekID,
		KEKVersion: versionFromVaultCT(ct),
		Ciphertext: []byte(ct),
	}, nil
}

func (v *VaultKMS) RotateKey(ctx context.Context, kekID string) error {
	_, err := v.do(ctx, http.MethodPost, fmt.Sprintf("/v1/%s/keys/%s/rotate", v.cfg.MountPath, kekID), nil)
	return err
}

func (v *VaultKMS) HealthCheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.Address+"/v1/sys/health", nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Vault returns various 2xx codes depending on standby/sealed state;
	// any 200/429/472/473 means reachable.
	switch resp.StatusCode {
	case 200, 429, 472, 473:
		return nil
	default:
		return fmt.Errorf("vault: unhealthy status %d", resp.StatusCode)
	}
}

// --- internals ---

type vaultResponse struct {
	Data   map[string]interface{} `json:"data"`
	Errors []string               `json:"errors,omitempty"`
}

func (v *VaultKMS) do(ctx context.Context, method, path string, body interface{}) (*vaultResponse, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.cfg.Address+path, rdr)
	if err != nil {
		return nil, err
	}
	if v.cfg.Token != "" {
		req.Header.Set("X-Vault-Token", v.cfg.Token)
	}
	if v.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.cfg.Namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var ve vaultResponse
		_ = json.Unmarshal(raw, &ve)
		return nil, fmt.Errorf("vault: %d %s", resp.StatusCode, strings.Join(ve.Errors, "; "))
	}
	if len(raw) == 0 {
		return &vaultResponse{}, nil
	}
	var out vaultResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// versionFromVaultCT parses the version embedded in a Vault Transit
// ciphertext. Format: "vault:vN:<base64>".
func versionFromVaultCT(ct string) int {
	parts := strings.SplitN(ct, ":", 3)
	if len(parts) < 3 || !strings.HasPrefix(parts[1], "v") {
		return 0
	}
	n, _ := strconv.Atoi(parts[1][1:])
	return n
}
