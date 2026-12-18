package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"kb/internal/store"
)

// requireAdmin guards admin endpoints with KB_ADMIN_TOKEN. An unset token
// disables the admin API entirely (fail closed) instead of leaving it open.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := s.cfg.AdminToken
		if token == "" {
			writeError(w, http.StatusServiceUnavailable, "admin api disabled: KB_ADMIN_TOKEN is not set")
			return
		}
		provided, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		// Compare digests so the comparison time does not depend on token length.
		providedSum := sha256.Sum256([]byte(provided))
		tokenSum := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(providedSum[:], tokenSum[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	return token, true
}

const (
	maxAdminBodyBytes = 64 << 20 // batch records may carry long full texts
	maxBatchDocuments = 500
)

// handleUpsertBatch accepts {"documents":[...]} or a bare JSON array of
// normalized records. Malformed individual records are reported in the 200
// response via failed/errors; malformed requests get 400 text.
func (s *Server) handleUpsertBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusBadRequest, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "cannot read request body")
		return
	}
	docs, err := decodeDocuments(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(docs) == 0 {
		writeError(w, http.StatusBadRequest, "documents must contain at least one record")
		return
	}
	if len(docs) > maxBatchDocuments {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many documents in one batch: %d (max %d)", len(docs), maxBatchDocuments))
		return
	}

	result, err := s.store.UpsertBatch(r.Context(), docs)
	if err != nil {
		slog.Error("admin batch upsert failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to store documents")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func decodeDocuments(body []byte) ([]store.DocumentInput, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("request body is empty")
	}
	switch trimmed[0] {
	case '[':
		var docs []store.DocumentInput
		if err := json.Unmarshal(trimmed, &docs); err != nil {
			return nil, fmt.Errorf("invalid documents array: %w", err)
		}
		return docs, nil
	case '{':
		var req struct {
			Documents []store.DocumentInput `json:"documents"`
		}
		if err := json.Unmarshal(trimmed, &req); err != nil {
			return nil, fmt.Errorf("invalid batch request: %w", err)
		}
		if req.Documents == nil {
			return nil, errors.New(`request must contain a "documents" array`)
		}
		return req.Documents, nil
	default:
		return nil, errors.New("request body must be a JSON array or an object with a documents array")
	}
}

// handleDeleteDocument removes one document: DELETE /admin/v1/documents?doc_id=<id>.
func (s *Server) handleDeleteDocument(w http.ResponseWriter, r *http.Request) {
	docID := strings.TrimSpace(r.URL.Query().Get("doc_id"))
	if docID == "" {
		writeError(w, http.StatusBadRequest, "query parameter doc_id is required")
		return
	}
	result, err := s.store.Delete(r.Context(), docID)
	if err != nil {
		slog.Error("admin delete failed", "doc_id", docID, "err", err)
		writeError(w, http.StatusInternalServerError, "failed to delete document")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
