package retrieval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kb/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "kb.sqlite3"), os.DirFS("../../migrations"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return st
}

func mustRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func seedDocs(t *testing.T, st *store.Store) {
	t.Helper()
	docs := []store.DocumentInput{
		{
			Namespace: "test",
			DocID:     "doc-a",
			Kind:      "cve",
			Title:     "Log4j RCE",
			Source:    "trickest/cve",
			IDs:       mustRaw(t, []string{"CVE-2021-44228"}),
			FullText:  "log4j remote code execution log4j log4j",
			Sections:  mustRaw(t, []store.Section{{Name: "Summary", Content: "log4j summary"}, {Name: "Exploit", Content: "log4j exploit steps"}}),
		},
		{
			Namespace: "test",
			DocID:     "doc-b",
			Kind:      "guide",
			Title:     "SQL Injection",
			Source:    "payloads",
			IDs:       mustRaw(t, []string{"CWE-89"}),
			FullText:  "union based injection in mysql injection",
		},
		{
			Namespace: "test",
			DocID:     "doc-c",
			Kind:      "guide",
			Title:     "XSS Payloads",
			Source:    "payloads",
			FullText:  "cross site scripting xss payloads",
		},
	}
	res, err := st.UpsertBatch(context.Background(), docs)
	if err != nil || res.Failed != 0 || res.Succeeded != len(docs) {
		t.Fatalf("seed upsert: res=%+v err=%v", res, err)
	}
}

func TestSearchHybridFusion(t *testing.T) {
	st := openTestStore(t)
	seedDocs(t, st)

	var embedCalls, qdrantCalls atomic.Int32
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		embedCalls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/embeddings" {
			t.Errorf("unexpected embedding request %s %s", r.Method, r.URL.Path)
		}
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode embedding request: %v", err)
		}
		if req.Model != "BAAI/bge-m3" || len(req.Input) != 1 || req.Input[0] != "log4j injection xss cross site scripting" {
			t.Errorf("unexpected embedding request: %+v", req)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"index": 0, "embedding": []float64{0.1, 0.2, 0.3}}},
		})
	}))
	defer embedSrv.Close()

	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qdrantCalls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/collections/sample-vectors/points/query" {
			t.Errorf("unexpected qdrant request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("api-key"); got != "secret-key" {
			t.Errorf("api-key header = %q, want secret-key", got)
		}
		var req struct {
			Query       []float64 `json:"query"`
			Limit       int       `json:"limit"`
			WithPayload bool      `json:"with_payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode qdrant request: %v", err)
		}
		if len(req.Query) != 3 || req.Query[0] != 0.1 || !req.WithPayload || req.Limit != 600 {
			t.Errorf("unexpected qdrant request: %+v", req)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{"points": []map[string]any{
				{"id": "p1", "score": 0.91, "payload": map[string]any{"doc_id": "doc-a", "section": "chunk0", "namespace": "test"}},
				{"id": "p2", "score": 0.82, "payload": map[string]any{"doc_id": "doc-a", "section": "chunk1"}},
				{"id": "p3", "score": 0.70, "payload": map[string]any{"doc_id": "doc-b"}},
				{"id": "p4", "score": 0.65, "payload": map[string]any{"section": "no doc id"}},
				{"id": "p5", "score": 0.60, "payload": map[string]any{"doc_id": "ghost"}},
			}},
			"status": "ok",
		})
	}))
	defer qdrantSrv.Close()

	searcher := NewSearcher(st,
		NewEmbeddingClient(embedSrv.URL, "BAAI/bge-m3"),
		NewQdrantClient(qdrantSrv.URL, "sample-vectors", "secret-key"),
	)

	res, err := searcher.Search(context.Background(), "log4j injection xss", 3)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if embedCalls.Load() != 1 || qdrantCalls.Load() != 1 {
		t.Errorf("embed calls = %d, qdrant calls = %d, want 1/1", embedCalls.Load(), qdrantCalls.Load())
	}
	if res.Query != "log4j injection xss" || res.Limit != 3 || res.Count != len(res.Results) {
		t.Errorf("result header = %+v", res)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", res.Warnings)
	}
	if len(res.Results) == 0 {
		t.Fatal("no results")
	}

	first := res.Results[0]
	if first.DocID != "doc-a" {
		t.Fatalf("first result = %+v, want doc-a", first)
	}
	if first.Match != "hybrid" {
		t.Errorf("doc-a match = %q, want hybrid", first.Match)
	}
	if first.Title != "Log4j RCE" || first.Kind != "cve" || first.Source != "trickest/cve" || first.Namespace != "test" {
		t.Errorf("card metadata = %+v", first)
	}
	if strings.Join(first.IDs, ",") != "CVE-2021-44228" {
		t.Errorf("card ids = %v", first.IDs)
	}
	if strings.Join(first.Sections, ",") != "Summary,Exploit" {
		t.Errorf("card sections = %v", first.Sections)
	}

	seen := map[string]int{}
	for _, c := range res.Results {
		seen[c.DocID]++
		if c.DocID == "ghost" {
			t.Errorf("stale qdrant doc hydrated: %+v", c)
		}
		if c.Match == "" || c.Score <= 0 {
			t.Errorf("card missing match/score: %+v", c)
		}
	}
	if seen["doc-a"] != 1 {
		t.Errorf("doc-a appeared %d times, want 1 (chunks must collapse)", seen["doc-a"])
	}
	if seen["doc-b"] != 1 || seen["doc-c"] != 1 {
		t.Errorf("expected doc-b and doc-c in results, got %v", seen)
	}
	if res.Results[0].Score <= res.Results[1].Score || res.Results[1].Score <= res.Results[2].Score {
		t.Errorf("results not sorted by fused score: %+v", res.Results)
	}
	// After acronym expansion ("xss" -> "cross site scripting") the FTS-only
	// doc-c matches more query terms and edges out the hybrid doc-b.
	if res.Results[1].DocID != "doc-c" || res.Results[1].Match != "keyword" {
		t.Errorf("second result = %+v, want keyword doc-c", res.Results[1])
	}
	if res.Results[2].DocID != "doc-b" || res.Results[2].Match != "hybrid" {
		t.Errorf("third result = %+v, want hybrid doc-b", res.Results[2])
	}
}

func TestSearchSemanticOnlyAndLimit(t *testing.T) {
	st := openTestStore(t)
	seedDocs(t, st)

	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"index": 0, "embedding": []float64{1, 0}}},
		})
	}))
	defer embedSrv.Close()
	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != "" {
			t.Errorf("unexpected api-key header %q", r.Header.Get("api-key"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{"points": []map[string]any{
				{"id": "p1", "score": 0.5, "payload": map[string]any{"doc_id": "doc-c"}},
				{"id": "p2", "score": 0.9, "payload": map[string]any{"doc_id": "doc-b"}}, // unsorted and higher
				{"id": "p3", "score": 0.7, "payload": map[string]any{"doc_id": "doc-b"}},
			}},
		})
	}))
	defer qdrantSrv.Close()

	searcher := NewSearcher(st,
		NewEmbeddingClient(embedSrv.URL, "BAAI/bge-m3"),
		NewQdrantClient(qdrantSrv.URL, "kb", ""),
	)
	res, err := searcher.Search(context.Background(), "zzz-nokeyword-match", 2)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(res.Results) != 2 {
		t.Fatalf("results = %d, want 2: %+v", len(res.Results), res.Results)
	}
	// Unsorted Qdrant points are re-sorted by best score after dedupe.
	if res.Results[0].DocID != "doc-b" || res.Results[0].Match != "semantic" || res.Results[1].DocID != "doc-c" {
		t.Errorf("results order/match = %+v", res.Results)
	}
	if res.Results[0].Score <= res.Results[1].Score {
		t.Errorf("scores not descending: %+v", res.Results)
	}
}

func TestSearchKeywordOnlyAndDefaults(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	docs := make([]store.DocumentInput, 0, 7)
	for i := 0; i < 7; i++ {
		docs = append(docs, store.DocumentInput{
			Namespace: "test",
			DocID:     "needle-" + string(rune('a'+i)),
			Kind:      "doc",
			Title:     "Needle doc",
			FullText:  "needle keyword content",
		})
	}
	if res, err := st.UpsertBatch(ctx, docs); err != nil || res.Succeeded != 7 {
		t.Fatalf("seed: res=%+v err=%v", res, err)
	}

	searcher := NewSearcher(st, nil, nil)
	res, err := searcher.Search(ctx, "needle", 0) // 0 -> default 5
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if res.Limit != DefaultLimit || len(res.Results) != DefaultLimit || res.Count != DefaultLimit {
		t.Errorf("default limit result = %+v", res)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "semantic search disabled") {
		t.Errorf("expected semantic-disabled warning, got %v", res.Warnings)
	}
	for _, c := range res.Results {
		if c.Match != "keyword" {
			t.Errorf("match = %q, want keyword", c.Match)
		}
		if c.Sections == nil || c.IDs == nil {
			t.Errorf("empty slices must be non-nil: %+v", c)
		}
	}

	res, err = searcher.Search(ctx, "needle", 2)
	if err != nil || len(res.Results) != 2 || res.Limit != 2 {
		t.Errorf("limit=2 result = %+v, %v", res, err)
	}
	if res.Results[0].Score <= res.Results[1].Score {
		t.Errorf("keyword scores not descending: %+v", res.Results)
	}

	// Over-limit requests are clamped to MaxLimit.
	if res, err := searcher.Search(ctx, "needle", 999); err != nil || res.Limit != MaxLimit {
		t.Errorf("clamped limit = %+v, %v", res, err)
	}

	// A query with no matches is an empty success.
	res, err = searcher.Search(ctx, "nomatch-anywhere", 5)
	if err != nil || len(res.Results) != 0 || res.Count != 0 || res.Results == nil {
		t.Errorf("empty search result = %+v, %v", res, err)
	}

	if _, err := searcher.Search(ctx, "   ", 5); err == nil {
		t.Error("blank query should be rejected")
	}
}

func TestSearchDegradesWhenSemanticFails(t *testing.T) {
	st := openTestStore(t)
	seedDocs(t, st)

	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "model overloaded", http.StatusServiceUnavailable)
	}))
	defer embedSrv.Close()

	searcher := NewSearcher(st,
		NewEmbeddingClient(embedSrv.URL, "BAAI/bge-m3"),
		NewQdrantClient("http://127.0.0.1:1", "kb", ""),
	)
	res, err := searcher.Search(context.Background(), "log4j", 5)
	if err != nil {
		t.Fatalf("Search should degrade, got error: %v", err)
	}
	if len(res.Results) == 0 || res.Results[0].DocID != "doc-a" || res.Results[0].Match != "keyword" {
		t.Errorf("degraded results = %+v", res.Results)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "semantic search unavailable") {
		t.Errorf("expected semantic warning, got %v", res.Warnings)
	}
}

func TestSearchDegradesWhenQdrantFails(t *testing.T) {
	st := openTestStore(t)
	seedDocs(t, st)

	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"index": 0, "embedding": []float64{0.5}}},
		})
	}))
	defer embedSrv.Close()
	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Must provide an API key", http.StatusUnauthorized)
	}))
	defer qdrantSrv.Close()

	searcher := NewSearcher(st,
		NewEmbeddingClient(embedSrv.URL, "BAAI/bge-m3"),
		NewQdrantClient(qdrantSrv.URL, "kb", "wrong"),
	)
	res, err := searcher.Search(context.Background(), "injection", 5)
	if err != nil {
		t.Fatalf("Search should degrade, got error: %v", err)
	}
	if len(res.Results) == 0 || res.Results[0].DocID != "doc-b" {
		t.Errorf("degraded results = %+v", res.Results)
	}
	joined := strings.Join(res.Warnings, " ")
	if !strings.Contains(joined, "semantic search unavailable") || !strings.Contains(joined, "401") {
		t.Errorf("warning should carry upstream status: %v", res.Warnings)
	}
}

func TestSearchFailsWhenAllChannelsFail(t *testing.T) {
	st := openTestStore(t)
	seedDocs(t, st)

	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer embedSrv.Close()
	searcher := NewSearcher(st,
		NewEmbeddingClient(embedSrv.URL, "BAAI/bge-m3"),
		NewQdrantClient("http://127.0.0.1:1", "kb", ""),
	)

	// Closing the store makes the FTS channel fail as well.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := searcher.Search(context.Background(), "log4j", 5); err == nil {
		t.Fatal("Search should fail when both channels fail")
	}

	// Keyword-only searcher with a closed store also reports an error, not empty results.
	keywordOnly := NewSearcher(st, nil, nil)
	if _, err := keywordOnly.Search(context.Background(), "log4j", 5); err == nil {
		t.Fatal("keyword-only Search should fail when FTS fails")
	}
}

func TestSearchDocIDLookup(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	docs := []store.DocumentInput{
		{Namespace: "cyber", DocID: "edb:12345", Kind: "exploit", Title: "EDB exploit", FullText: "exploit body"},
		{Namespace: "cyber", DocID: "edb:2021", Kind: "exploit", Title: "Year-like exploit", FullText: "other body"},
		{Namespace: "cyber", DocID: "nuclei:http/cves/2021/CVE-2021-44228.yaml", Kind: "nuclei_template", Title: "Log4j", FullText: "template body"},
	}
	if res, err := st.UpsertBatch(ctx, docs); err != nil || res.Succeeded != 3 {
		t.Fatalf("seed: res=%+v err=%v", res, err)
	}
	s := NewSearcher(st, nil, nil)

	for _, q := range []string{"edb:12345", "12345"} {
		res, err := s.Search(ctx, q, 5)
		if err != nil {
			t.Fatalf("Search(%q): %v", q, err)
		}
		if len(res.Results) != 1 || res.Results[0].DocID != "edb:12345" || res.Results[0].Match != "doc_id" || res.Results[0].Score != 1.0 {
			t.Errorf("Search(%q) = %+v, want exact doc_id hit", q, res.Results)
		}
	}

	// A bare year must not be resolved as an EDB numeric id.
	res, err := s.Search(ctx, "2021", 5)
	if err != nil {
		t.Fatalf("Search(2021): %v", err)
	}
	for _, c := range res.Results {
		if c.DocID == "edb:2021" {
			t.Errorf("bare year resolved as EDB id: %+v", c)
		}
	}

	// Path fragment resolves nuclei template doc ids.
	res, err = s.Search(ctx, "cves/2021", 5)
	if err != nil {
		t.Fatalf("Search(cves/2021): %v", err)
	}
	if len(res.Results) == 0 || res.Results[0].DocID != "nuclei:http/cves/2021/CVE-2021-44228.yaml" || res.Results[0].Match != "doc_id" {
		t.Errorf("Search(cves/2021) = %+v, want nuclei path fragment hit", res.Results)
	}
}

func TestSearchAttackIdentifiers(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	docs := []store.DocumentInput{
		{Namespace: "cyber", DocID: "redsage:frameworks/T1486_Data Encrypted for Impact.md", Kind: "attck_framework", Title: "Data Encrypted for Impact", IDs: mustRaw(t, []string{"T1486"}), FullText: "ransomware encryption technique"},
		{Namespace: "cyber", DocID: "redsage:frameworks/T1003.001_OS Credential Dumping.md", Kind: "attck_framework", Title: "OS Credential Dumping", IDs: mustRaw(t, []string{"T1003.001", "T1003"}), FullText: "credential dumping technique"},
	}
	if res, err := st.UpsertBatch(ctx, docs); err != nil || res.Succeeded != 2 {
		t.Fatalf("seed: res=%+v err=%v", res, err)
	}
	s := NewSearcher(st, nil, nil)

	res, err := s.Search(ctx, "T1486", 5)
	if err != nil {
		t.Fatalf("Search(T1486): %v", err)
	}
	if len(res.Results) != 1 || res.Results[0].DocID != "redsage:frameworks/T1486_Data Encrypted for Impact.md" || res.Results[0].Match != "identifier" || res.Results[0].Score != 1.0 {
		t.Errorf("Search(T1486) = %+v, want identifier hit", res.Results)
	}

	// Lowercase codes are normalised and parent technique codes match subtasks.
	res, err = s.Search(ctx, "t1003", 5)
	if err != nil {
		t.Fatalf("Search(t1003): %v", err)
	}
	if len(res.Results) != 1 || res.Results[0].Match != "identifier" {
		t.Errorf("Search(t1003) = %+v, want identifier hit", res.Results)
	}
}

func TestExpandQueryChineseRedTeam(t *testing.T) {
	cases := map[string]string{
		"提权":     "privilege escalation",
		"内网横向移动": "lateral movement",
		"永恒之蓝":   "eternalblue",
		"冰蝎":     "behinder",
		"勒索软件":   "ransomware",
		"域控":     "domain controller",
	}
	for q, want := range cases {
		if got := ExpandQuery(q); !strings.Contains(got, want) {
			t.Errorf("ExpandQuery(%q) = %q, want substring %q", q, got, want)
		}
	}
	if got := ExpandQuery("abc xyz"); got != "" {
		t.Errorf("ExpandQuery(unknown english) = %q, want empty", got)
	}
	// Acronyms expand on word boundaries only: "rce" must not match inside
	// "source", while a standalone token does expand.
	if got := ExpandQuery("ssti"); !strings.Contains(got, "server side template injection") {
		t.Errorf("ExpandQuery(ssti) = %q, want template injection expansion", got)
	}
	if got := ExpandQuery("source code"); strings.Contains(got, "remote code execution") {
		t.Errorf("ExpandQuery(source code) = %q, acronym matched inside a word", got)
	}
	if got := ExpandQuery("cs 上线"); !strings.Contains(got, "cobalt strike") {
		t.Errorf("ExpandQuery(cs 上线) = %q, want cobalt strike expansion", got)
	}
}

func TestNormalizeQueryFullWidth(t *testing.T) {
	if got := normalizeQuery("ｌｏｇ４ｊ"); got != "log4j" {
		t.Errorf("normalizeQuery(full-width) = %q, want log4j", got)
	}
	if got := normalizeQuery("ＬＯＧ４Ｊ　x"); got != "LOG4J x" {
		t.Errorf("normalizeQuery(full-width upper) = %q", got)
	}
}

func TestQdrantClientErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, strings.Repeat("x", 400), http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := NewQdrantClient(srv.URL, "kb", "")
	_, err := client.Query(context.Background(), []float64{1}, 5)
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("qdrant error = %v, want status in message", err)
	}

	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer badJSON.Close()
	if _, err := NewQdrantClient(badJSON.URL, "kb", "").Query(context.Background(), []float64{1}, 5); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestEmbeddingClientErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no model", http.StatusNotFound)
	}))
	defer srv.Close()
	if _, err := NewEmbeddingClient(srv.URL, "m").Embed(context.Background(), "q"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("embedding error = %v, want 404", err)
	}

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer empty.Close()
	if _, err := NewEmbeddingClient(empty.URL, "m").Embed(context.Background(), "q"); err == nil {
		t.Fatal("expected empty-vector error")
	}
}
