// Package config loads runtime configuration from environment variables.
// We deliberately avoid a full config framework here — the article's
// experiment runs with a handful of knobs and the env-only flow keeps
// the deployment story trivial.
package config

import (
	"os"
	"strings"
)

type Config struct {
	Server ServerConfig
	KMS    KMSConfig
}

type ServerConfig struct {
	// Addr is the listen address, e.g. ":8080".
	Addr string
}

type KMSConfig struct {
	// Backend is "memory" (default, for the local experiment) or "vault".
	Backend string
	// Vault-specific fields (ignored when Backend != "vault").
	VaultAddress   string
	VaultToken     string
	VaultMount     string
	VaultNamespace string
}

func Load() (*Config, error) {
	cfg := &Config{
		Server: ServerConfig{
			Addr: env("BYOE_ADDR", ":8080"),
		},
		KMS: KMSConfig{
			Backend:        strings.ToLower(env("BYOE_KMS_BACKEND", "memory")),
			VaultAddress:   env("VAULT_ADDR", "http://localhost:8200"),
			VaultToken:     env("VAULT_TOKEN", ""),
			VaultMount:     env("VAULT_TRANSIT_MOUNT", "transit"),
			VaultNamespace: env("VAULT_NAMESPACE", ""),
		},
	}
	return cfg, nil
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}
