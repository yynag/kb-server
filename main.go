// Command kb runs the generic knowledge-base HTTP service.
//
// Subcommands:
//
//	kb serve        start the HTTP service (health, /mcp, /admin/v1) on :9025
//	kb healthcheck  probe the local /healthz endpoint (for container health checks)
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"kb/internal/buildinfo"
	"kb/internal/config"
	"kb/internal/retrieval"
	"kb/internal/server"
	"kb/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kb:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kb <serve|healthcheck>")
	}
	switch args[0] {
	case "serve":
		return serve()
	case "healthcheck":
		return healthcheck()
	default:
		return fmt.Errorf("unknown command %q (usage: kb <serve|healthcheck>)", args[0])
	}
}

func serve() error {
	cfg := config.FromEnv()
	if err := cfg.Validate(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	migrations, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("load embedded migrations: %w", err)
	}
	slog.Info("starting kb", "version", buildinfo.Version, "listen", cfg.ListenAddr, "db", cfg.DBPath, "semantic", cfg.SemanticEnabled())
	st, err := store.Open(ctx, cfg.DBPath, migrations)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			slog.Error("close store", "err", err)
		}
	}()

	var embedder *retrieval.EmbeddingClient
	var qdrant *retrieval.QdrantClient
	if cfg.SemanticEnabled() {
		embedder = retrieval.NewEmbeddingClient(cfg.EmbeddingURL, cfg.EmbeddingModel)
		qdrant = retrieval.NewQdrantClient(cfg.QdrantURL, cfg.QdrantCollection, cfg.QdrantAPIKey)
	} else {
		slog.Warn("semantic search disabled: set EMBEDDING_URL and QDRANT_URL to enable Qdrant retrieval")
	}
	if cfg.AdminToken == "" {
		slog.Warn("admin api disabled: set KB_ADMIN_TOKEN to enable /admin/v1 ingestion endpoints")
	}
	searcher := retrieval.NewSearcher(st, embedder, qdrant)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           server.New(cfg, st, searcher).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: MCP Streamable HTTP may hold SSE streams open.
	}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("kb listening", "addr", cfg.ListenAddr)
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
		slog.Info("shutting down kb")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown http server: %w", err)
		}
		return nil
	}
}

// healthcheck probes the local /healthz endpoint. It exists so the distroless
// runtime container can declare a Docker HEALTHCHECK without a shell or curl.
func healthcheck() error {
	target := healthcheckTarget()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return fmt.Errorf("healthcheck %s: %w", target, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck %s: unexpected status %s", target, resp.Status)
	}
	return nil
}

// healthcheckTarget resolves the URL to probe: KB_HEALTH_URL when set, else
// http://127.0.0.1:<port>/healthz using KB_LISTEN_ADDR's port (default 9025).
func healthcheckTarget() string {
	if target := strings.TrimSpace(os.Getenv("KB_HEALTH_URL")); target != "" {
		return target
	}
	port := "9025"
	if _, p, err := net.SplitHostPort(strings.TrimSpace(os.Getenv("KB_LISTEN_ADDR"))); err == nil && p != "" {
		port = p
	}
	return "http://127.0.0.1:" + port + "/healthz"
}
