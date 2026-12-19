// Package server exposes the kb HTTP surface on one port: the health check,
// the MCP Streamable HTTP endpoint (/mcp) and the token-protected admin
// ingestion API (/admin/v1/...).
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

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
// search/read tools and requires a token (KB_MCP_TOKEN, falling back to
// KB_ADMIN_TOKEN) sent as a Bearer header or a ?token= query parameter;
// ingestion lives under /admin/v1 and requires KB_ADMIN_TOKEN.
func New(cfg config.Config, st *store.Store, searcher *retrieval.Searcher) *Server {
	s := &Server{cfg: cfg, store: st, searcher: searcher}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("/mcp", s.requireMCPAuth(newMCPHandler(searcher, st)))
	s.mux.Handle("POST /admin/v1/documents/batch", s.requireAdmin(http.HandlerFunc(s.handleUpsertBatch)))
	s.mux.Handle("DELETE /admin/v1/documents", s.requireAdmin(http.HandlerFunc(s.handleDeleteDocument)))
	return s
}

// requireMCPAuth guards the MCP endpoint. The token comes from KB_MCP_TOKEN
// when set, otherwise KB_ADMIN_TOKEN; an unset token disables the endpoint
// (fail closed). Callers may present it either as an "Authorization: Bearer
// <token>" header or as a "?token=<token>" query parameter (for clients that
// cannot set custom headers).
func (s *Server) requireMCPAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := s.cfg.MCPAuthToken()
		if token == "" {
			writeError(w, http.StatusServiceUnavailable, "mcp endpoint disabled: KB_MCP_TOKEN / KB_ADMIN_TOKEN is not set")
			return
		}
		if provided, ok := bearerToken(r.Header.Get("Authorization")); ok && tokenMatches(provided, token) {
			next.ServeHTTP(w, r)
			return
		}
		if provided := strings.TrimSpace(r.URL.Query().Get("token")); tokenMatches(provided, token) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "unauthorized")
	})
}

// tokenMatches compares a supplied token against the configured one using
// SHA-256 digests so comparison time does not depend on token length.
func tokenMatches(provided, token string) bool {
	if provided == "" || token == "" {
		return false
	}
	providedSum := sha256.Sum256([]byte(provided))
	tokenSum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(providedSum[:], tokenSum[:]) == 1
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
