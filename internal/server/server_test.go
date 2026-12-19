package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"kb/internal/buildinfo"
	"kb/internal/config"
	"kb/internal/retrieval"
	"kb/internal/store"
)

const testAdminToken = "test-admin-token"

type testEnv struct {
	t     *testing.T
	url   string
	cfg   config.Config
	store *store.Store
}

// newTestEnv starts an httptest server backed by a real temp SQLite store.
// A nil mutate keeps the default config (admin token set, no semantic channel).
func newTestEnv(t *testing.T, mutate func(*config.Config), embedURL, qdrantURL string) *testEnv {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "kb.sqlite3"), os.DirFS("../../migrations"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	cfg := config.Config{
		AdminToken:       testAdminToken,
		EmbeddingURL:     embedURL,
		EmbeddingModel:   "BAAI/bge-m3",
		QdrantURL:        qdrantURL,
		QdrantCollection: "sample-collection",
		QdrantAPIKey:     "qk",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	var embedder *retrieval.EmbeddingClient
	var qdrant *retrieval.QdrantClient
	if cfg.SemanticEnabled() {
		embedder = retrieval.NewEmbeddingClient(cfg.EmbeddingURL, cfg.EmbeddingModel)
		qdrant = retrieval.NewQdrantClient(cfg.QdrantURL, cfg.QdrantCollection, cfg.QdrantAPIKey)
	}
	srv := httptest.NewServer(New(cfg, st, retrieval.NewSearcher(st, embedder, qdrant)).Handler())
	t.Cleanup(func() {
		srv.Close()
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return &testEnv{t: t, url: srv.URL, cfg: cfg, store: st}
}

func (e *testEnv) adminRequest(method, path, token string, body []byte) (int, http.Header, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.url+path, reader)
	if err != nil {
		e.t.Fatalf("build request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, resp.Header, raw
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

// mcpPost sends one JSON-RPC message to /mcp and decodes either a JSON or an
// SSE response body (the transport may answer with either).
func (e *testEnv) mcpPost(body string) (int, http.Header, *rpcResponse) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.url+"/mcp", strings.NewReader(body))
	if err != nil {
		e.t.Fatalf("build mcp request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("POST /mcp: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read /mcp response: %v", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return resp.StatusCode, resp.Header, nil
	}
	payload := raw
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		var data []string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.HasPrefix(line, "data:") {
				data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		payload = []byte(strings.Join(data, "\n"))
	}
	var out rpcResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		e.t.Fatalf("decode rpc response (content-type %q): %v; raw=%s", resp.Header.Get("Content-Type"), err, raw)
	}
	return resp.StatusCode, resp.Header, &out
}

func (e *testEnv) mcpInitialize() *rpcResponse {
	e.t.Helper()
	code, _, resp := e.mcpPost(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"kb-test","version":"1.0"}}}`)
	if code != http.StatusOK || resp == nil || resp.Error != nil {
		e.t.Fatalf("initialize failed: status=%d resp=%+v", code, resp)
	}
	code, _, notif := e.mcpPost(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if (code != http.StatusAccepted && code != http.StatusOK) || notif != nil {
		e.t.Fatalf("notifications/initialized: status=%d resp=%+v", code, notif)
	}
	return resp
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (e *testEnv) mcpListTools() []mcpTool {
	e.t.Helper()
	code, _, resp := e.mcpPost(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if code != http.StatusOK || resp == nil || resp.Error != nil {
		e.t.Fatalf("tools/list failed: status=%d resp=%+v", code, resp)
	}
	var result struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		e.t.Fatalf("decode tools/list: %v (raw=%s)", err, resp.Result)
	}
	return result.Tools
}

type mcpToolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

func (e *testEnv) mcpCallTool(id int, name string, args map[string]any) (*mcpToolResult, *rpcError) {
	e.t.Helper()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		e.t.Fatalf("marshal tool params: %v", err)
	}
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":%s}`, id, params)
	code, _, resp := e.mcpPost(body)
	if code != http.StatusOK || resp == nil {
		e.t.Fatalf("tools/call %s failed: status=%d resp=%+v", name, code, resp)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	var tr mcpToolResult
	if err := json.Unmarshal(resp.Result, &tr); err != nil {
		e.t.Fatalf("decode tools/call result: %v (raw=%s)", err, resp.Result)
	}
	return &tr, nil
}

// decodeToolPayload extracts the structured payload of a successful tool call.
func decodeToolPayload[T any](t *testing.T, res *mcpToolResult) T {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool returned isError: %s", toolResultText(res))
	}
	var out T
	if len(res.StructuredContent) > 0 {
		if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
			t.Fatalf("decode structuredContent: %v (raw=%s)", err, res.StructuredContent)
		}
		return out
	}
	if len(res.Content) == 0 {
		t.Fatal("tool result has no content")
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("decode tool text content: %v (raw=%s)", err, res.Content[0].Text)
	}
	return out
}

func toolResultText(res *mcpToolResult) string {
	parts := make([]string, 0, len(res.Content))
	for _, c := range res.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}

func uploadDoc(docID, title, fullText string) map[string]any {
	return map[string]any{
		"namespace": "test",
		"doc_id":    docID,
		"kind":      "doc",
		"title":     title,
		"source":    "unit-test",
		"ids":       []string{"CVE-2021-44228"},
		"metadata":  map[string]any{"repo": "test"},
		"full_text": fullText,
	}
}

func TestHealthz(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	code, headers, body := env.adminRequest(http.MethodGet, "/healthz", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, body=%s", code, body)
	}
	if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	var out map[string]string
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if out["status"] != "ok" || out["service"] != "kb" || out["version"] != buildinfo.Version {
		t.Errorf("healthz payload = %v", out)
	}
	if code, _, _ := env.adminRequest(http.MethodPost, "/healthz", "", nil); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", code)
	}
}

func TestAdminAuth(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	body := []byte(`{"documents":[{"namespace":"test","doc_id":"d1","kind":"doc","title":"D1","full_text":"body"}]}`)

	cases := []struct {
		name   string
		token  string
		header string
		want   int
	}{
		{"missing header", "", "", http.StatusUnauthorized},
		{"wrong token", "nope", "", http.StatusUnauthorized},
		{"wrong scheme", testAdminToken, "Basic " + testAdminToken, http.StatusUnauthorized},
		{"correct token", testAdminToken, "", http.StatusOK},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodPost, env.url+"/admin/v1/documents/batch", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		} else if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}

	// Deleting is protected by the same middleware.
	if code, _, _ := env.adminRequest(http.MethodDelete, "/admin/v1/documents?doc_id=d1", "", nil); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated delete = %d, want 401", code)
	}

	// An unset KB_ADMIN_TOKEN disables the admin API (fail closed).
	disabled := newTestEnv(t, func(c *config.Config) { c.AdminToken = "" }, "", "")
	code, _, raw := disabled.adminRequest(http.MethodPost, "/admin/v1/documents/batch", "anything", body)
	if code != http.StatusServiceUnavailable || !strings.Contains(string(raw), "KB_ADMIN_TOKEN") {
		t.Errorf("disabled admin = %d %q", code, raw)
	}
}

func TestMCPAuth(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"kb-test","version":"1.0"}}}`
	do := func(target, authHeader string) (int, http.Header) {
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build mcp request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", target, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}

	cases := []struct {
		name   string
		target string
		header string
		want   int
	}{
		{"missing auth", env.url + "/mcp", "", http.StatusUnauthorized},
		{"wrong bearer", env.url + "/mcp", "Bearer nope", http.StatusUnauthorized},
		{"wrong scheme", env.url + "/mcp", "Basic " + testAdminToken, http.StatusUnauthorized},
		{"bearer token", env.url + "/mcp", "Bearer " + testAdminToken, http.StatusOK},
		{"query token", env.url + "/mcp?token=" + url.QueryEscape(testAdminToken), "", http.StatusOK},
		{"wrong query token", env.url + "/mcp?token=nope", "", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		code, hdr := do(tc.target, tc.header)
		if code != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, code, tc.want)
		}
		if tc.want == http.StatusUnauthorized && hdr.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: WWW-Authenticate = %q, want Bearer", tc.name, hdr.Get("WWW-Authenticate"))
		}
	}

	// KB_MCP_TOKEN, when set, takes precedence over KB_ADMIN_TOKEN for /mcp.
	scoped := newTestEnv(t, func(c *config.Config) { c.MCPToken = "mcp-only-token" }, "", "")
	if code, _ := do(scoped.url+"/mcp", "Bearer "+testAdminToken); code != http.StatusUnauthorized {
		t.Errorf("admin token with KB_MCP_TOKEN set = %d, want 401", code)
	}
	if code, _ := do(scoped.url+"/mcp", "Bearer mcp-only-token"); code != http.StatusOK {
		t.Errorf("KB_MCP_TOKEN bearer = %d, want 200", code)
	}
	if code, _ := do(scoped.url+"/mcp?token=mcp-only-token", ""); code != http.StatusOK {
		t.Errorf("KB_MCP_TOKEN query = %d, want 200", code)
	}

	// No token configured disables the MCP endpoint (fail closed).
	disabled := newTestEnv(t, func(c *config.Config) { c.AdminToken = ""; c.MCPToken = "" }, "", "")
	if code, _ := do(disabled.url+"/mcp", "Bearer anything"); code != http.StatusServiceUnavailable {
		t.Errorf("disabled mcp = %d, want 503", code)
	}
}

func TestAdminUpsertDelete(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	ctx := context.Background()

	doc1 := uploadDoc("CVE-2021-44228", "Log4j RCE", "full log4j text with unique-alpha-token")
	doc1["sections"] = []map[string]any{
		{"name": "Summary", "content": "summary body"},
		{"name": "Exploit", "content": "exploit body"},
	}
	doc2 := uploadDoc("guide/sql injection.md", "SQL Injection", "union based injection guide")
	doc2["search_text"] = "custom searchable beta-token"
	invalid := map[string]any{"namespace": "test", "doc_id": "bad", "kind": "doc", "title": "Bad", "full_text": ""}

	payload, err := json.Marshal(map[string]any{"documents": []any{doc1, doc2, invalid}})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	code, _, raw := env.adminRequest(http.MethodPost, "/admin/v1/documents/batch", testAdminToken, payload)
	if code != http.StatusOK {
		t.Fatalf("batch upsert = %d %s", code, raw)
	}
	var res store.BatchResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode batch result: %v (raw=%s)", err, raw)
	}
	if res.Succeeded != 2 || res.Failed != 1 || len(res.Errors) != 1 || res.Errors[0].Index != 2 || res.Errors[0].DocID != "bad" {
		t.Errorf("batch result = %+v", res)
	}
	if res.Version.BatchID <= 0 || res.Version.RecordedAt == "" {
		t.Errorf("missing version: %+v", res.Version)
	}
	if res.DocVersions["CVE-2021-44228"] != 1 || res.DocVersions["guide/sql injection.md"] != 1 {
		t.Errorf("doc_versions = %v", res.DocVersions)
	}
	if !strings.Contains(string(raw), `"version":{"batch_id"`) || !strings.Contains(string(raw), `"errors":[{`) {
		t.Errorf("response JSON shape unexpected: %s", raw)
	}
	firstBatch := res.Version.BatchID

	// Re-sending the same payload is idempotent: no version bumps, new batch id.
	code, _, raw = env.adminRequest(http.MethodPost, "/admin/v1/documents/batch", testAdminToken, payload)
	if code != http.StatusOK {
		t.Fatalf("second batch upsert = %d %s", code, raw)
	}
	res = store.BatchResult{}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode second batch result: %v", err)
	}
	if res.Succeeded != 2 || res.Failed != 1 || res.Unchanged != 2 {
		t.Errorf("idempotent batch result = %+v", res)
	}
	if res.DocVersions["CVE-2021-44228"] != 1 || res.Version.BatchID <= firstBatch {
		t.Errorf("idempotent versions = %+v", res)
	}

	// Bare array body is accepted too.
	bare := []byte(`[{"namespace":"test","doc_id":"doc-3","kind":"note","title":"Third","full_text":"third body"}]`)
	code, _, raw = env.adminRequest(http.MethodPost, "/admin/v1/documents/batch", testAdminToken, bare)
	if code != http.StatusOK {
		t.Fatalf("bare array upsert = %d %s", code, raw)
	}
	res = store.BatchResult{}
	if err := json.Unmarshal(raw, &res); err != nil || res.Succeeded != 1 || res.Failed != 0 {
		t.Errorf("bare array result = %+v, err=%v", res, err)
	}

	// Stored content is readable in full with sections intact.
	text, err := env.store.ReadText(ctx, "CVE-2021-44228", "")
	if err != nil || text != "full log4j text with unique-alpha-token" {
		t.Errorf("stored full text = %q, %v", text, err)
	}
	doc, err := env.store.GetDocument(ctx, "CVE-2021-44228")
	if err != nil || strings.Join(doc.Sections, ",") != "Summary,Exploit" {
		t.Errorf("stored doc = %+v, %v", doc, err)
	}

	// Delete by doc_id (contains a slash and a space: query escaping is exercised).
	delPath := "/admin/v1/documents?doc_id=" + url.QueryEscape("guide/sql injection.md")
	code, _, raw = env.adminRequest(http.MethodDelete, delPath, testAdminToken, nil)
	if code != http.StatusOK {
		t.Fatalf("delete = %d %s", code, raw)
	}
	var del store.DeleteResult
	if err := json.Unmarshal(raw, &del); err != nil {
		t.Fatalf("decode delete result: %v", err)
	}
	if del.Succeeded != 1 || del.NotFound || del.Version.BatchID <= firstBatch {
		t.Errorf("delete result = %+v", del)
	}
	if _, err := env.store.GetDocument(ctx, "guide/sql injection.md"); err == nil {
		t.Error("deleted document still present")
	}

	// Deleting again is idempotent and reports not_found.
	code, _, raw = env.adminRequest(http.MethodDelete, delPath, testAdminToken, nil)
	if code != http.StatusOK {
		t.Fatalf("second delete = %d %s", code, raw)
	}
	del = store.DeleteResult{}
	if err := json.Unmarshal(raw, &del); err != nil || del.Succeeded != 0 || !del.NotFound {
		t.Errorf("second delete result = %+v, err=%v", del, err)
	}

	// Request-level problems are 400 + text.
	badCases := []struct {
		name   string
		method string
		path   string
		body   []byte
	}{
		{"malformed json", http.MethodPost, "/admin/v1/documents/batch", []byte(`{"documents":`)},
		{"missing documents key", http.MethodPost, "/admin/v1/documents/batch", []byte(`{"foo":1}`)},
		{"empty documents", http.MethodPost, "/admin/v1/documents/batch", []byte(`{"documents":[]}`)},
		{"wrong body type", http.MethodPost, "/admin/v1/documents/batch", []byte(`"nope"`)},
		{"too many documents", http.MethodPost, "/admin/v1/documents/batch", func() []byte {
			docs := make([]map[string]any, 0, maxBatchDocuments+1)
			for i := 0; i <= maxBatchDocuments; i++ {
				docs = append(docs, uploadDoc(fmt.Sprintf("d-%d", i), "t", "b"))
			}
			b, _ := json.Marshal(map[string]any{"documents": docs})
			return b
		}()},
		{"delete without doc_id", http.MethodDelete, "/admin/v1/documents", nil},
	}
	for _, tc := range badCases {
		code, headers, raw := env.adminRequest(tc.method, tc.path, testAdminToken, tc.body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body=%s)", tc.name, code, raw)
		}
		if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s: Content-Type = %q, want text/plain", tc.name, ct)
		}
	}
}

func TestMCPToolsListAndNoAdminTools(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	initResp := env.mcpInitialize()
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(initResp.Result, &initResult); err != nil {
		t.Fatalf("decode initialize: %v (raw=%s)", err, initResp.Result)
	}
	if initResult.ServerInfo.Name != "kb" || initResult.ServerInfo.Version != buildinfo.Version {
		t.Errorf("serverInfo = %+v", initResult.ServerInfo)
	}
	if initResult.ProtocolVersion == "" || len(initResult.Capabilities.Tools) == 0 {
		t.Errorf("initialize result = %+v", initResult)
	}

	tools := env.mcpListTools()
	if len(tools) != 2 {
		t.Fatalf("tools/list returned %d tools, want 2: %+v", len(tools), tools)
	}
	byName := map[string]mcpTool{}
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	for _, name := range []string{"search", "read"} {
		if _, ok := byName[name]; !ok {
			t.Errorf("tool %q missing; got %v", name, byName)
		}
	}
	for name := range byName {
		if name != "search" && name != "read" {
			t.Errorf("unexpected MCP tool %q (admin API must not be exposed)", name)
		}
	}

	// Schema sanity: search requires query with optional limit; read requires doc_id.
	searchProps, _ := byName["search"].InputSchema["properties"].(map[string]any)
	if _, ok := searchProps["query"]; !ok {
		t.Errorf("search schema missing query: %v", searchProps)
	}
	if _, ok := searchProps["limit"]; !ok {
		t.Errorf("search schema missing limit: %v", searchProps)
	}
	readProps, _ := byName["read"].InputSchema["properties"].(map[string]any)
	for _, prop := range []string{"doc_id", "section", "offset", "max_chars"} {
		if _, ok := readProps[prop]; !ok {
			t.Errorf("read schema missing %s: %v", prop, readProps)
		}
	}
	if req, _ := byName["read"].InputSchema["required"].([]any); len(req) != 1 || req[0] != "doc_id" {
		t.Errorf("read required = %v, want [doc_id]", req)
	}

	// Unknown tool -> JSON-RPC error.
	if _, rpcErr := env.mcpCallTool(3, "admin_upsert", map[string]any{}); rpcErr == nil {
		t.Error("calling unknown tool should return a JSON-RPC error")
	}
}

func TestMCPReadPaginationAndSections(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	ctx := context.Background()

	var b strings.Builder
	for i := 0; i < 250; i++ {
		fmt.Fprintf(&b, "row%03d 中文内容 ✓🔥 — payload-%03d\n", i, i)
	}
	fullText := b.String()
	sectionContent := "section-only 内容：' OR 1=1 -- 结束"
	in := store.DocumentInput{
		Namespace: "test",
		DocID:     "doc/with space.md",
		Kind:      "guide",
		Title:     "Pagination Doc",
		Source:    "unit",
		IDs:       json.RawMessage(`["CVE-2021-44228","CWE-502"]`),
		FullText:  fullText,
		Sections:  json.RawMessage(fmt.Sprintf(`[{"name":"Intro","content":"intro body"},{"name":"Details","content":%q}]`, sectionContent)),
	}
	if res, err := env.store.UpsertBatch(ctx, []store.DocumentInput{in}); err != nil || res.Succeeded != 1 {
		t.Fatalf("seed doc: res=%+v err=%v", res, err)
	}
	if res, err := env.store.UpsertBatch(ctx, []store.DocumentInput{
		{Namespace: "test", DocID: "small", Kind: "doc", Title: "Small", FullText: "short text"},
	}); err != nil || res.Succeeded != 1 {
		t.Fatalf("seed small: res=%+v err=%v", res, err)
	}
	env.mcpInitialize()

	// Paginate the full text 137 runes at a time; concatenation must equal the source.
	var collected strings.Builder
	offset := 0
	pageSize := 137
	pages := 0
	for {
		res, rpcErr := env.mcpCallTool(10+pages, "read", map[string]any{
			"doc_id": "doc/with space.md", "offset": offset, "max_chars": pageSize,
		})
		if rpcErr != nil {
			t.Fatalf("read page %d rpc error: %+v", pages, rpcErr)
		}
		page := decodeToolPayload[readOutput](t, res)
		if !utf8.ValidString(page.Content) {
			t.Fatalf("page %d split a multi-byte character", pages)
		}
		if page.TotalChars != utf8.RuneCountInString(fullText) {
			t.Errorf("page %d total_chars = %d, want %d", pages, page.TotalChars, utf8.RuneCountInString(fullText))
		}
		if page.Offset != offset || page.MaxChars != pageSize {
			t.Errorf("page %d echoed offset/max_chars = %d/%d", pages, page.Offset, page.MaxChars)
		}
		if page.DocID != "doc/with space.md" || page.Title != "Pagination Doc" || page.Kind != "guide" || page.Source != "unit" {
			t.Errorf("page %d metadata = %+v", pages, page)
		}
		if strings.Join(page.IDs, ",") != "CVE-2021-44228,CWE-502" || strings.Join(page.Sections, ",") != "Intro,Details" {
			t.Errorf("page %d ids/sections = %v / %v", pages, page.IDs, page.Sections)
		}
		if page.Section != "" {
			t.Errorf("page %d unexpected section %q", pages, page.Section)
		}
		collected.WriteString(page.Content)
		pages++
		if page.NextOffset == nil {
			if page.Truncated || len([]rune(page.Content)) > pageSize {
				t.Errorf("final page flags = truncated:%v len:%d", page.Truncated, len([]rune(page.Content)))
			}
			break
		}
		if *page.NextOffset != offset+len([]rune(page.Content)) {
			t.Fatalf("page %d next_offset = %d, want %d", pages, *page.NextOffset, offset+len([]rune(page.Content)))
		}
		if len([]rune(page.Content)) != pageSize || !page.Truncated {
			t.Errorf("non-final page %d len=%d truncated=%v", pages, len([]rune(page.Content)), page.Truncated)
		}
		offset = *page.NextOffset
		if pages > 1000 {
			t.Fatal("pagination did not terminate")
		}
	}
	if collected.String() != fullText {
		t.Errorf("reconstructed text differs: got %d bytes, want %d", collected.Len(), len(fullText))
	}
	wantPages := (utf8.RuneCountInString(fullText) + pageSize - 1) / pageSize
	if pages != wantPages {
		t.Errorf("pages = %d, want %d", pages, wantPages)
	}

	// Reading a named section returns the section text, not the full document.
	res, rpcErr := env.mcpCallTool(50, "read", map[string]any{"doc_id": "doc/with space.md", "section": "Details"})
	if rpcErr != nil {
		t.Fatalf("read section rpc error: %+v", rpcErr)
	}
	sec := decodeToolPayload[readOutput](t, res)
	if sec.Section != "Details" || sec.Content != sectionContent || sec.TotalChars != utf8.RuneCountInString(sectionContent) || sec.NextOffset != nil || sec.Truncated {
		t.Errorf("section read = %+v", sec)
	}

	// Without max_chars the complete text is returned in one response.
	res, rpcErr = env.mcpCallTool(51, "read", map[string]any{"doc_id": "doc/with space.md"})
	if rpcErr != nil {
		t.Fatalf("read complete rpc error: %+v", rpcErr)
	}
	full := decodeToolPayload[readOutput](t, res)
	if full.Content != fullText || full.MaxChars != 0 || full.NextOffset != nil || full.Truncated || full.TotalChars != utf8.RuneCountInString(fullText) {
		t.Errorf("complete read: len=%d want=%d max_chars=%d next=%v truncated=%v total=%d", len(full.Content), len(fullText), full.MaxChars, full.NextOffset, full.Truncated, full.TotalChars)
	}
	if utf8.RuneCountInString(fullText) <= 6000 {
		t.Fatalf("fixture must exceed 6000 runes to prove there is no implicit cap: %d", utf8.RuneCountInString(fullText))
	}

	// Small docs finish in one call as well.
	res, rpcErr = env.mcpCallTool(53, "read", map[string]any{"doc_id": "small"})
	if rpcErr != nil {
		t.Fatalf("read small rpc error: %+v", rpcErr)
	}
	small := decodeToolPayload[readOutput](t, res)
	if small.Content != "short text" || small.MaxChars != 0 || small.NextOffset != nil || small.TotalChars != 10 || small.Truncated {
		t.Errorf("small read = %+v", small)
	}

	// Offset at/beyond the end returns empty content with no next offset.
	res, rpcErr = env.mcpCallTool(52, "read", map[string]any{"doc_id": "small", "offset": 999})
	if rpcErr != nil {
		t.Fatalf("read past end rpc error: %+v", rpcErr)
	}
	past := decodeToolPayload[readOutput](t, res)
	if past.Content != "" || past.NextOffset != nil || past.TotalChars != 10 || past.Truncated {
		t.Errorf("read past end = %+v", past)
	}
}

func TestMCPReadErrors(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	ctx := context.Background()
	in := store.DocumentInput{
		Namespace: "test", DocID: "doc-1", Kind: "doc", Title: "Doc", FullText: "body text",
		Sections: json.RawMessage(`[{"name":"OnlySection","content":"only section content"}]`),
	}
	if _, err := env.store.UpsertBatch(ctx, []store.DocumentInput{in}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	env.mcpInitialize()

	errCases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"missing doc_id", map[string]any{}, "doc_id is required"},
		{"unknown doc", map[string]any{"doc_id": "nope"}, "document not found"},
		{"unknown section", map[string]any{"doc_id": "doc-1", "section": "Missing"}, "available sections: OnlySection"},
		{"negative offset", map[string]any{"doc_id": "doc-1", "offset": -1}, "offset must be >= 0"},
		{"zero max_chars", map[string]any{"doc_id": "doc-1", "max_chars": 0}, "max_chars must be between"},
		{"huge max_chars", map[string]any{"doc_id": "doc-1", "max_chars": maxMaxChars + 1}, "max_chars must be between"},
	}
	for i, tc := range errCases {
		res, rpcErr := env.mcpCallTool(60+i, "read", tc.args)
		if rpcErr != nil {
			t.Errorf("%s: unexpected JSON-RPC error: %+v", tc.name, rpcErr)
			continue
		}
		if !res.IsError {
			t.Errorf("%s: expected tool error, got %+v", tc.name, res)
			continue
		}
		if text := toolResultText(res); !strings.Contains(text, tc.want) {
			t.Errorf("%s: error text %q does not contain %q", tc.name, text, tc.want)
		}
	}
}

func TestMCPSearchKeywordAndParams(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	ctx := context.Background()

	docs := make([]store.DocumentInput, 0, 7)
	for i := 0; i < 7; i++ {
		d := store.DocumentInput{
			Namespace: "test",
			DocID:     fmt.Sprintf("needle-%d", i),
			Kind:      "guide",
			Title:     fmt.Sprintf("Needle %d", i),
			Source:    "unit",
			IDs:       json.RawMessage(`["CWE-89"]`),
			FullText:  fmt.Sprintf("needle payload %d", i),
		}
		if i == 0 {
			d.Sections = json.RawMessage(`[{"name":"Usage","content":"needle usage"}]`)
		}
		docs = append(docs, d)
	}
	if res, err := env.store.UpsertBatch(ctx, docs); err != nil || res.Succeeded != 7 {
		t.Fatalf("seed: res=%+v err=%v", res, err)
	}
	env.mcpInitialize()

	// limit omitted -> default 5
	res, rpcErr := env.mcpCallTool(70, "search", map[string]any{"query": "needle"})
	if rpcErr != nil {
		t.Fatalf("search rpc error: %+v", rpcErr)
	}
	out := decodeToolPayload[retrieval.Result](t, res)
	if out.Limit != retrieval.DefaultLimit || out.Count != retrieval.DefaultLimit || len(out.Results) != retrieval.DefaultLimit {
		t.Errorf("default search = %+v", out)
	}
	for _, card := range out.Results {
		if card.DocID == "" || card.Title == "" || card.Kind == "" || card.Source == "" || card.Match != "keyword" || card.Score <= 0 {
			t.Errorf("incomplete card: %+v", card)
		}
		if card.IDs == nil || card.Sections == nil {
			t.Errorf("card slices must be non-nil: %+v", card)
		}
	}
	// The text content mirrors the structured payload for clients without structuredContent support.
	if len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, `"doc_id"`) {
		t.Errorf("search text content missing JSON: %+v", res.Content)
	}
	foundCardWithSection := false
	for _, card := range out.Results {
		if card.DocID == "needle-0" {
			foundCardWithSection = true
			if strings.Join(card.Sections, ",") != "Usage" || strings.Join(card.IDs, ",") != "CWE-89" {
				t.Errorf("needle-0 card = %+v", card)
			}
		}
	}
	if !foundCardWithSection {
		t.Errorf("needle-0 not in top results: %+v", out.Results)
	}

	// explicit limit honoured
	res, rpcErr = env.mcpCallTool(71, "search", map[string]any{"query": "needle", "limit": 2})
	if rpcErr != nil {
		t.Fatalf("search limit rpc error: %+v", rpcErr)
	}
	out = decodeToolPayload[retrieval.Result](t, res)
	if out.Limit != 2 || len(out.Results) != 2 || out.Count != 2 {
		t.Errorf("limit=2 search = %+v", out)
	}

	// Bad parameters are tool errors.
	for i, args := range []map[string]any{
		{},
		{"query": "   "},
		{"query": "needle", "limit": 0},
		{"query": "needle", "limit": retrieval.MaxLimit + 1},
	} {
		res, rpcErr := env.mcpCallTool(72+i, "search", args)
		if rpcErr != nil {
			t.Errorf("args %v: unexpected rpc error %+v", args, rpcErr)
			continue
		}
		if !res.IsError {
			t.Errorf("args %v: expected tool error, got %+v", args, res)
		}
	}
}

func TestMCPSearchWithSemanticBackend(t *testing.T) {
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"index": 0, "embedding": []float64{0.2, 0.8}}},
		})
	}))
	defer embedSrv.Close()
	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/collections/sample-collection/points/query" {
			t.Errorf("qdrant path = %s", r.URL.Path)
		}
		if r.Header.Get("api-key") != "qk" {
			t.Errorf("qdrant api-key = %q", r.Header.Get("api-key"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{"points": []map[string]any{
				{"id": "p1", "score": 0.88, "payload": map[string]any{"doc_id": "doc-sem", "namespace": "test", "chunk": 0}},
				{"id": "p2", "score": 0.77, "payload": map[string]any{"doc_id": "doc-both"}},
			}},
		})
	}))
	defer qdrantSrv.Close()

	env := newTestEnv(t, nil, embedSrv.URL, qdrantSrv.URL)
	ctx := context.Background()
	docs := []store.DocumentInput{
		{Namespace: "test", DocID: "doc-sem", Kind: "cve", Title: "Semantic Only", Source: "cve", IDs: json.RawMessage(`["CVE-2021-44228"]`), FullText: "semantic match body", Sections: json.RawMessage(`[{"name":"Details","content":"details"}]`)},
		{Namespace: "test", DocID: "doc-both", Kind: "guide", Title: "Hybrid Doc", Source: "guide", FullText: "hybrid keywordmatch body"},
		{Namespace: "test", DocID: "doc-keyword", Kind: "guide", Title: "Keyword Only", Source: "guide", FullText: "keywordmatch only body"},
	}
	if res, err := env.store.UpsertBatch(ctx, docs); err != nil || res.Succeeded != 3 {
		t.Fatalf("seed: res=%+v err=%v", res, err)
	}
	env.mcpInitialize()

	res, rpcErr := env.mcpCallTool(80, "search", map[string]any{"query": "keywordmatch"})
	if rpcErr != nil {
		t.Fatalf("search rpc error: %+v", rpcErr)
	}
	out := decodeToolPayload[retrieval.Result](t, res)
	if len(out.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", out.Warnings)
	}
	if len(out.Results) != 3 {
		t.Fatalf("results = %+v", out.Results)
	}
	// doc-both matched both channels (keyword + semantic 0.77) and therefore
	// outranks the semantic-only doc-sem (0.88) under absolute vector scoring.
	if out.Results[0].DocID != "doc-both" || out.Results[0].Match != "hybrid" {
		t.Errorf("first result = %+v, want hybrid doc-both", out.Results[0])
	}
	byID := map[string]retrieval.Card{}
	for _, card := range out.Results {
		byID[card.DocID] = card
	}
	if card := byID["doc-sem"]; card.Match != "semantic" || strings.Join(card.Sections, ",") != "Details" || strings.Join(card.IDs, ",") != "CVE-2021-44228" {
		t.Errorf("doc-sem card = %+v", card)
	}
	if card := byID["doc-keyword"]; card.Match != "keyword" {
		t.Errorf("doc-keyword card = %+v", card)
	}
	if out.Results[0].Score <= out.Results[1].Score {
		t.Errorf("scores not descending: %+v", out.Results)
	}
}

func TestMCPRequiresNoSessionHeader(t *testing.T) {
	env := newTestEnv(t, nil, "", "")
	// Stateless transport: tools/list works on a fresh connection without initialize.
	code, headers, resp := env.mcpPost(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if code != http.StatusOK || resp == nil || resp.Error != nil {
		t.Fatalf("stateless tools/list = %d resp=%+v headers=%v", code, resp, headers)
	}
	if sid := headers.Get("Mcp-Session-Id"); sid != "" {
		t.Logf("server issued session id %q in stateless mode", sid)
	}
}

func TestPaginate(t *testing.T) {
	text := "ab中文🔥cd"
	// runes: a b 中 文 🔥 c d (7 runes)
	p := paginate(text, 0, 3)
	if p.Content != "ab中" || p.Total != 7 || p.Next == nil || *p.Next != 3 {
		t.Errorf("page1 = %+v", p)
	}
	p = paginate(text, 3, 3)
	if p.Content != "文🔥c" || p.Next == nil || *p.Next != 6 {
		t.Errorf("page2 = %+v", p)
	}
	p = paginate(text, 6, 3)
	if p.Content != "d" || p.Next != nil {
		t.Errorf("page3 = %+v", p)
	}
	p = paginate(text, 0, 7)
	if p.Content != text || p.Next != nil {
		t.Errorf("exact page = %+v", p)
	}
	p = paginate(text, 5, 2)
	if p.Content != "cd" || p.Next != nil {
		t.Errorf("tail page = %+v", p)
	}
	p = paginate("", 0, 10)
	if p.Content != "" || p.Total != 0 || p.Next != nil {
		t.Errorf("empty page = %+v", p)
	}
	p = paginate(text, 99, 10)
	if p.Content != "" || p.Total != 7 || p.Next != nil {
		t.Errorf("out-of-range page = %+v", p)
	}
	// maxChars <= 0 means no cap: complete remainder from offset.
	p = paginate(text, 0, 0)
	if p.Content != text || p.Total != 7 || p.Next != nil {
		t.Errorf("uncapped page = %+v", p)
	}
	p = paginate(text, 3, 0)
	if p.Content != "文🔥cd" || p.Next != nil {
		t.Errorf("uncapped tail = %+v", p)
	}
}
