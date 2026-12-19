package config

import (
	"strings"
	"testing"
)

func TestFromEnvDefaults(t *testing.T) {
	for _, key := range []string{
		"KB_LISTEN_ADDR", "KB_DB_PATH", "KB_ADMIN_TOKEN", "KB_MCP_TOKEN", "EMBEDDING_URL", "EMBEDDING_MODEL",
		"QDRANT_URL", "QDRANT_COLLECTION", "QDRANT_API_KEY",
	} {
		t.Setenv(key, "")
	}
	cfg := FromEnv()
	if cfg.ListenAddr != ":9025" {
		t.Errorf("ListenAddr = %q, want :9025", cfg.ListenAddr)
	}
	if cfg.DBPath != "/data/kb.sqlite3" {
		t.Errorf("DBPath = %q, want /data/kb.sqlite3", cfg.DBPath)
	}
	if cfg.AdminToken != "" {
		t.Errorf("AdminToken = %q, want empty", cfg.AdminToken)
	}
	if cfg.MCPToken != "" {
		t.Errorf("MCPToken = %q, want empty", cfg.MCPToken)
	}
	if cfg.EmbeddingModel != "BAAI/bge-m3" {
		t.Errorf("EmbeddingModel = %q", cfg.EmbeddingModel)
	}
	if cfg.QdrantCollection != "kb" {
		t.Errorf("QdrantCollection = %q, want kb", cfg.QdrantCollection)
	}
	if cfg.SemanticEnabled() {
		t.Error("SemanticEnabled should be false without EMBEDDING_URL/QDRANT_URL")
	}
}

func TestFromEnvOverrides(t *testing.T) {
	t.Setenv("KB_LISTEN_ADDR", "127.0.0.1:9999")
	t.Setenv("KB_DB_PATH", "/tmp/other.sqlite3")
	t.Setenv("KB_ADMIN_TOKEN", " tok ")
	t.Setenv("KB_MCP_TOKEN", " mcp ")
	t.Setenv("EMBEDDING_URL", "http://embedding:80/")
	t.Setenv("EMBEDDING_MODEL", "custom-model")
	t.Setenv("QDRANT_URL", "http://host.docker.internal:9024/")
	t.Setenv("QDRANT_COLLECTION", "sample-collection")
	t.Setenv("QDRANT_API_KEY", " key ")

	cfg := FromEnv()
	if cfg.ListenAddr != "127.0.0.1:9999" || cfg.DBPath != "/tmp/other.sqlite3" || cfg.AdminToken != "tok" {
		t.Errorf("basic overrides = %+v", cfg)
	}
	if cfg.MCPToken != "mcp" {
		t.Errorf("MCPToken = %q, want mcp", cfg.MCPToken)
	}
	if cfg.EmbeddingURL != "http://embedding:80" || cfg.QdrantURL != "http://host.docker.internal:9024" {
		t.Errorf("urls should be trimmed of trailing slashes: %+v", cfg)
	}
	if cfg.EmbeddingModel != "custom-model" || cfg.QdrantCollection != "sample-collection" || cfg.QdrantAPIKey != "key" {
		t.Errorf("model/qdrant overrides = %+v", cfg)
	}
	if !cfg.SemanticEnabled() {
		t.Error("SemanticEnabled should be true")
	}

	// Only one half configured keeps semantic search off.
	t.Setenv("QDRANT_URL", "")
	if FromEnv().SemanticEnabled() {
		t.Error("SemanticEnabled should require both EMBEDDING_URL and QDRANT_URL")
	}
}

func TestValidateRequiresMCPToken(t *testing.T) {
	var cfg Config
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "KB_MCP_TOKEN") {
		t.Errorf("Validate() without KB_MCP_TOKEN = %v, want error mentioning KB_MCP_TOKEN", err)
	}
	if err := (Config{MCPToken: "t"}).Validate(); err != nil {
		t.Errorf("Validate() with KB_MCP_TOKEN = %v, want nil", err)
	}
}
