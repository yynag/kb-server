package retrieval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"time"
)

// QdrantClient issues read-only similarity queries against one Qdrant
// collection. It never creates, indexes or mutates collections or points.
type QdrantClient struct {
	baseURL    string
	collection string
	apiKey     string
	http       *http.Client
}

// NewQdrantClient builds a query-only client for the given collection.
func NewQdrantClient(baseURL, collection, apiKey string) *QdrantClient {
	return &QdrantClient{
		baseURL:    baseURL,
		collection: collection,
		apiKey:     apiKey,
		http:       &http.Client{Timeout: 15 * time.Second},
	}
}

// QdrantHit is a document-level semantic match derived from a Qdrant point.
type QdrantHit struct {
	DocID string
	Score float64
}

// Query searches the configured collection with a dense vector.
//
// Qdrant points are expected to carry at least {"doc_id": "<documents.doc_id>"}
// in their payload (namespace/chunk fields are allowed and ignored). Multiple
// chunks of the same document collapse to their best score; hits are returned
// in descending score order.
func (c *QdrantClient) Query(ctx context.Context, vector []float64, limit int) ([]QdrantHit, error) {
	reqBody, err := json.Marshal(map[string]any{
		"query":        vector,
		"limit":        limit,
		"with_payload": true,
		"with_vector":  false,
	})
	if err != nil {
		return nil, fmt.Errorf("encode qdrant query: %w", err)
	}
	endpoint := c.baseURL + "/collections/" + url.PathEscape(c.collection) + "/points/query"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("build qdrant request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("api-key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call qdrant: %w", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read qdrant response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("qdrant returned %s: %s", resp.Status, bodySnippet(payload))
	}

	var out struct {
		Result struct {
			Points []struct {
				Score   float64        `json:"score"`
				Payload map[string]any `json:"payload"`
			} `json:"points"`
		} `json:"result"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("decode qdrant response: %w", err)
	}

	hits := make([]QdrantHit, 0, len(out.Result.Points))
	pos := make(map[string]int, len(out.Result.Points))
	for _, p := range out.Result.Points {
		docID, _ := p.Payload["doc_id"].(string)
		if docID == "" {
			continue
		}
		if i, ok := pos[docID]; ok {
			if p.Score > hits[i].Score {
				hits[i].Score = p.Score
			}
			continue
		}
		pos[docID] = len(hits)
		hits = append(hits, QdrantHit{DocID: docID, Score: p.Score})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Score > hits[j].Score })
	return hits, nil
}
