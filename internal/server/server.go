// Package server exposes the kb HTTP surface on one port: the health check,
// the MCP Streamable HTTP endpoint (/mcp) and the token-protected admin
// ingestion API (/admin/v1/...).
package server

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"kb/internal/buildinfo"
	"kb/internal/config"
	"kb/internal/retrieval"
	"kb/internal/store"
)

// Server holds the shared dependencies and the routed HTTP handler.
type Server struct {
	cfg      config.Config
	store    *store.Store
	searcher *retrieval.Searcher
	mux      *http.ServeMux
}

// New builds the HTTP server. The MCP endpoint exposes only the read-only
// search/read tools; ingestion lives under /admin/v1 and requires KB_ADMIN_TOKEN.
func New(cfg config.Config, st *store.Store, searcher *retrieval.Searcher) *Server {
	s := &Server{cfg: cfg, store: st, searcher: searcher}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("/mcp", newMCPHandler(searcher, st))
	s.mux.Handle("POST /admin/v1/documents/batch", s.requireAdmin(http.HandlerFunc(s.handleUpsertBatch)))
	s.mux.Handle("DELETE /admin/v1/documents", s.requireAdmin(http.HandlerFunc(s.handleDeleteDocument)))
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "kb",
		"version": buildinfo.Version,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write json response", "err", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	http.Error(w, msg, status)
}
