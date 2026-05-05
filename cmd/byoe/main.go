package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"byoe-service/internal/api"
	"byoe-service/internal/config"
	"byoe-service/internal/core"
	"byoe-service/internal/kms"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	km, err := buildKMS(cfg.KMS)
	if err != nil {
		log.Fatalf("init kms: %v", err)
	}

	svc := core.NewBYOEService(km)
	srv := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           api.NewServer(svc).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		log.Printf("BYOE service listening on %s (kms=%s)", cfg.Server.Addr, cfg.KMS.Backend)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	// Graceful shutdown on SIGINT/SIGTERM so in-flight requests can
	// finish (and any DEK material in their stack frames is zeroed).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	log.Println("shutdown complete")
}

func buildKMS(c config.KMSConfig) (kms.KeyManager, error) {
	switch c.Backend {
	case "vault":
		return kms.NewVaultClient(kms.VaultConfig{
			Address:   c.VaultAddress,
			Token:     c.VaultToken,
			MountPath: c.VaultMount,
			Namespace: c.VaultNamespace,
		}), nil
	default:
		// Memory backend is the default so the experiment runs
		// without external dependencies. The cryptographic flow is
		// identical — only the location of the KEK changes.
		return kms.NewMemoryKMS(), nil
	}
}
