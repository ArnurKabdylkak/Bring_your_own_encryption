// Package client is a small Go SDK for the BYOE service, just enough
// to reproduce the experiment in the article: encrypt a payload, then
// decrypt the resulting envelope and verify the round-trip.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"byoe-service/internal/domain"
)

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

func New(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: http.DefaultClient}
}

func (c *Client) Encrypt(ctx context.Context, req *domain.EncryptRequest) (*domain.EncryptResponse, error) {
	var resp domain.EncryptResponse
	if err := c.post(ctx, "/v1/encrypt", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Decrypt(ctx context.Context, req *domain.DecryptRequest) (*domain.DecryptResponse, error) {
	var resp domain.DecryptResponse
	if err := c.post(ctx, "/v1/decrypt", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) post(ctx context.Context, path string, in, out interface{}) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("byoe: %s: %s", resp.Status, string(b))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
