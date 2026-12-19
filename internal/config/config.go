// Package config reads kb runtime settings from environment variables.
package config

import (
	"errors"
	"os"
	"strings"
)

// Config is the resolved runtime configuration for the kb server.
type Config struct {
	ListenAddr       string
	DBPath           string
	AdminToken       string
	MCPToken         string
	EmbeddingURL     string
	EmbeddingModel   string
	QdrantURL        string
	QdrantCollection string
	QdrantAPIKey     string
}

// FromEnv builds a Config from KB_*, EMBEDDING_* and QDRANT_* variables.
func FromEnv() Config {
	return Config{
		ListenAddr:       env("KB_LISTEN_ADDR", ":9025"),
		DBPath:           env("KB_DB_PATH", "/data/kb.sqlite3"),
		AdminToken:       strings.TrimSpace(os.Getenv("KB_ADMIN_TOKEN")),
		MCPToken:         strings.TrimSpace(os.Getenv("KB_MCP_TOKEN")),
		EmbeddingURL:     strings.TrimRight(strings.TrimSpace(os.Getenv("EMBEDDING_URL")), "/"),
		EmbeddingModel:   env("EMBEDDING_MODEL", "BAAI/bge-m3"),
		QdrantURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("QDRANT_URL")), "/"),
		QdrantCollection: env("QDRANT_COLLECTION", "kb"),
		QdrantAPIKey:     strings.TrimSpace(os.Getenv("QDRANT_API_KEY")),
	}
}

// Validate checks required runtime settings. KB_MCP_TOKEN is mandatory: the
// service refuses to start without it.
func (c Config) Validate() error {
	if c.MCPToken == "" {
		return errors.New("KB_MCP_TOKEN is required")
	}
	return nil
}

// SemanticEnabled reports whether both the embedding service and Qdrant are
// configured; the semantic channel needs both.
func (c Config) SemanticEnabled() bool {
	return c.EmbeddingURL != "" && c.QdrantURL != ""
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
