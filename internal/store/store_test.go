package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// testMigrations exposes the repository's migrations directory to store tests.
func testMigrations() fs.FS {
	return os.DirFS("../../migrations")
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "kb.sqlite3"), testMigrations())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

func rawJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func docInput(docID, title, fullText string) DocumentInput {
	return DocumentInput{
		Namespace: "test",
		DocID:     docID,
		Kind:      "doc",
		Title:     title,
		Source:    "unit",
		FullText:  fullText,
	}
}

func countRows(t *testing.T, st *Store, table string) int {
	t.Helper()
	var n int
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestOpenPragmasAndMigrations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "dir", "kb.sqlite3")
	st, err := Open(ctx, path, testMigrations())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	pragmas := []struct {
		db    *Store
		query string
		want  string
	}{
		{st, "PRAGMA journal_mode", "wal"},
		{st, "PRAGMA synchronous", "1"}, // NORMAL
		{st, "PRAGMA foreign_keys", "1"},
		{st, "PRAGMA busy_timeout", "10000"},
		{st, "PRAGMA query_only", "0"},
	}
	for _, p := range pragmas {
		var got string
		if err := p.db.writeDB.QueryRowContext(ctx, p.query).Scan(&got); err != nil {
			t.Fatalf("writer %s: %v", p.query, err)
		}
		if !strings.EqualFold(got, p.want) {
			t.Errorf("writer %s = %q, want %q", p.query, got, p.want)
		}
	}
	readPragmas := []struct {
		query string
		want  string
	}{
		{"PRAGMA journal_mode", "wal"},
		{"PRAGMA foreign_keys", "1"},
		{"PRAGMA busy_timeout", "10000"},
		{"PRAGMA query_only", "1"},
	}
	for _, p := range readPragmas {
		var got string
		if err := st.readDB.QueryRowContext(ctx, p.query).Scan(&got); err != nil {
			t.Fatalf("reader %s: %v", p.query, err)
		}
		if !strings.EqualFold(got, p.want) {
			t.Errorf("reader %s = %q, want %q", p.query, got, p.want)
		}
	}
	if got := st.writeDB.Stats().MaxOpenConnections; got != 1 {
		t.Errorf("writer MaxOpenConnections = %d, want 1", got)
	}
	if got := st.readDB.Stats().MaxOpenConnections; got < 4 {
		t.Errorf("reader MaxOpenConnections = %d, want >= 4", got)
	}

	// The read-only pool must reject writes.
	if _, err := st.readDB.ExecContext(ctx, `DELETE FROM documents`); err == nil {
		t.Error("reader pool accepted a write")
	}

	// All required tables exist.
	for _, table := range []string{"documents", "document_contents", "sections", "fts", "ids", "ingest_batches", "schema_migrations"} {
		var name string
		err := st.readDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE name = ?`, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}
	var migrationCount int
	if err := st.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 1`).Scan(&migrationCount); err != nil || migrationCount != 1 {
		t.Errorf("schema_migrations version 1 count = %d, err = %v", migrationCount, err)
	}

	// Data survives close/reopen and migrations are not re-applied.
	in := docInput("persist", "Persist", "persisted body")
	if _, err := st.UpsertBatch(ctx, []DocumentInput{in}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	again, err := Open(ctx, path, testMigrations())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()
	text, err := again.ReadText(ctx, "persist", "")
	if err != nil || text != "persisted body" {
		t.Errorf("ReadText after reopen = %q, %v", text, err)
	}
	if err := again.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migrationCount); err != nil || migrationCount != 2 {
		t.Errorf("schema_migrations count after reopen = %d, err = %v", migrationCount, err)
	}
}

func TestUpsertReadFullTextAndSections(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	var b strings.Builder
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&b, "第%04d行 line-%04d: remote code execution 远程代码执行 payload ✓ 🔥\n", i, i)
	}
	fullText := b.String()
	if !utf8.ValidString(fullText) || len(fullText) < 50000 {
		t.Fatalf("test fixture too small: %d bytes", len(fullText))
	}
	sectionA := "Section A body — 第一节内容"
	sectionB := "Section B body\nsecond section"

	in := DocumentInput{
		Namespace: " sample-ns ",
		DocID:     " CVE-2021-44228 ",
		Kind:      "cve",
		Title:     "  Log4j RCE  ",
		Source:    "trickest/cve",
		IDs:       rawJSON(t, []string{"CWE-502", "CVE-2021-44228", "custom-id", "CVE-2021-44228"}),
		Metadata:  json.RawMessage(`{"repo":"trickest_cve","year":2021,"nested":{"z":1,"a":2}}`),
		FullText:  fullText,
		Sections:  rawJSON(t, []Section{{Name: "Description", Content: sectionA}, {Name: "References", Content: sectionB}}),
	}
	res, err := st.UpsertBatch(ctx, []DocumentInput{in})
	if err != nil {
		t.Fatalf("UpsertBatch: %v", err)
	}
	if res.Succeeded != 1 || res.Failed != 0 || res.Unchanged != 0 {
		t.Fatalf("unexpected batch result: %+v", res)
	}
	if res.DocVersions["CVE-2021-44228"] != 1 || res.Version.BatchID <= 0 {
		t.Errorf("unexpected versions: %+v", res)
	}
	if _, err := time.Parse(time.RFC3339Nano, res.Version.RecordedAt); err != nil {
		t.Errorf("RecordedAt not RFC3339Nano: %q", res.Version.RecordedAt)
	}
	if res.Errors == nil || len(res.Errors) != 0 {
		t.Errorf("Errors should be an empty non-nil slice, got %#v", res.Errors)
	}

	doc, err := st.GetDocument(ctx, "CVE-2021-44228")
	if err != nil {
		t.Fatalf("GetDocument: %v", err)
	}
	if doc.Namespace != "sample-ns" || doc.Kind != "cve" || doc.Title != "Log4j RCE" || doc.Source != "trickest/cve" || doc.Version != 1 {
		t.Errorf("unexpected document metadata: %+v", doc)
	}
	wantIDs := []string{"CVE-2021-44228", "CWE-502", "custom-id"} // sorted, deduplicated
	if strings.Join(doc.IDs, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("IDs = %v, want %v", doc.IDs, wantIDs)
	}
	if got := strings.Join(doc.Sections, ","); got != "Description,References" {
		t.Errorf("Sections = %q", got)
	}

	// Full text is returned byte-for-byte, never truncated.
	got, err := st.ReadText(ctx, "CVE-2021-44228", "")
	if err != nil {
		t.Fatalf("ReadText full: %v", err)
	}
	if got != fullText {
		t.Errorf("full text mismatch: got %d bytes, want %d bytes", len(got), len(fullText))
	}
	gotSection, err := st.ReadText(ctx, "CVE-2021-44228", "Description")
	if err != nil || gotSection != sectionA {
		t.Errorf("ReadText section = %q, %v", gotSection, err)
	}
	if _, err := st.ReadText(ctx, "CVE-2021-44228", "Nope"); !errors.Is(err, ErrSectionNotFound) {
		t.Errorf("missing section error = %v, want ErrSectionNotFound", err)
	}
	if _, err := st.ReadText(ctx, "missing-doc", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing doc error = %v, want ErrNotFound", err)
	}
	if _, err := st.GetDocument(ctx, "missing-doc"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDocument missing error = %v, want ErrNotFound", err)
	}

	// Metadata is stored canonicalized (object keys sorted, number literals kept).
	var metadata string
	if err := st.readDB.QueryRow(`SELECT metadata_json FROM documents WHERE doc_id = ?`, "CVE-2021-44228").Scan(&metadata); err != nil {
		t.Fatalf("read metadata: %v", err)
	}
	if metadata != `{"nested":{"a":2,"z":1},"repo":"trickest_cve","year":2021}` {
		t.Errorf("canonical metadata = %s", metadata)
	}

	// ids table is populated and classified.
	rows, err := st.readDB.Query(`SELECT id_type, id_value FROM ids WHERE doc_id = ? ORDER BY id_value`, "CVE-2021-44228")
	if err != nil {
		t.Fatalf("query ids: %v", err)
	}
	defer rows.Close()
	gotTypes := map[string]string{}
	for rows.Next() {
		var typ, val string
		if err := rows.Scan(&typ, &val); err != nil {
			t.Fatalf("scan id: %v", err)
		}
		gotTypes[val] = typ
	}
	wantTypes := map[string]string{"CVE-2021-44228": "cve", "CWE-502": "cwe", "custom-id": ""}
	for val, want := range wantTypes {
		if gotTypes[val] != want {
			t.Errorf("id %s type = %q, want %q", val, gotTypes[val], want)
		}
	}

	// Search text defaults to title + ids + full_text when search_text is absent.
	var searchText string
	if err := st.readDB.QueryRow(`SELECT search_text FROM fts`).Scan(&searchText); err != nil {
		t.Fatalf("read fts row: %v", err)
	}
	for _, want := range []string{"Log4j RCE", "CVE-2021-44228", "远程代码执行"} {
		if !strings.Contains(searchText, want) {
			t.Errorf("default search_text missing %q", want)
		}
	}
}

func TestCustomSearchTextAndIdempotentUpsert(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	searchText := "alpha-only-searchable-keyword"
	in := DocumentInput{
		Namespace:  "test",
		DocID:      "doc-1",
		Kind:       "note",
		Title:      "Original title",
		Source:     "unit",
		IDs:        rawJSON(t, []string{"CVE-2020-0001"}),
		Metadata:   json.RawMessage(`{"b":2,"a":1}`),
		FullText:   "original body with legacyterm",
		Sections:   rawJSON(t, []Section{{Name: "One", Content: "first section"}}),
		SearchText: &searchText,
	}
	res, err := st.UpsertBatch(ctx, []DocumentInput{in})
	if err != nil || res.Succeeded != 1 || res.Unchanged != 0 || res.DocVersions["doc-1"] != 1 {
		t.Fatalf("first upsert: res=%+v err=%v", res, err)
	}
	firstBatch := res.Version.BatchID

	// FTS only sees search_text, not the full text, when search_text is given.
	if hits, err := st.SearchFTS(ctx, "alpha-only-searchable-keyword", 10); err != nil || len(hits) != 1 || hits[0].DocID != "doc-1" {
		t.Errorf("search_text hit = %+v, %v", hits, err)
	}
	if hits, err := st.SearchFTS(ctx, "legacyterm", 10); err != nil || len(hits) != 0 {
		t.Errorf("full_text leaked into FTS: %+v, %v", hits, err)
	}

	// Identical record (metadata keys in another order) is a no-op: version stays 1.
	same := in
	same.Metadata = json.RawMessage(`{"a":1,"b":2}`)
	res, err = st.UpsertBatch(ctx, []DocumentInput{same})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if res.Succeeded != 1 || res.Unchanged != 1 || res.DocVersions["doc-1"] != 1 || res.Version.BatchID <= firstBatch {
		t.Errorf("idempotent upsert result = %+v", res)
	}
	var batchID int64
	var version int64
	if err := st.readDB.QueryRow(`SELECT batch_id, version FROM documents WHERE doc_id = ?`, "doc-1").Scan(&batchID, &version); err != nil {
		t.Fatalf("read doc state: %v", err)
	}
	if batchID != firstBatch || version != 1 {
		t.Errorf("unchanged record was rewritten: batch_id=%d version=%d", batchID, version)
	}
	if n := countRows(t, st, "documents"); n != 1 {
		t.Errorf("documents count = %d, want 1", n)
	}

	// Changing content bumps the version and replaces children and FTS text.
	changed := in
	changed.Title = "Updated title"
	changed.FullText = "updated body with newterm"
	changed.Sections = rawJSON(t, []Section{{Name: "Two", Content: "second section"}})
	changed.IDs = rawJSON(t, []string{"CWE-79"})
	changed.SearchText = nil
	res, err = st.UpsertBatch(ctx, []DocumentInput{changed})
	if err != nil {
		t.Fatalf("third upsert: %v", err)
	}
	if res.Unchanged != 0 || res.DocVersions["doc-1"] != 2 {
		t.Errorf("changed upsert result = %+v", res)
	}
	doc, err := st.GetDocument(ctx, "doc-1")
	if err != nil {
		t.Fatalf("GetDocument: %v", err)
	}
	if doc.Title != "Updated title" || doc.Version != 2 || strings.Join(doc.IDs, ",") != "CWE-79" || strings.Join(doc.Sections, ",") != "Two" {
		t.Errorf("updated document = %+v", doc)
	}
	if text, err := st.ReadText(ctx, "doc-1", ""); err != nil || text != "updated body with newterm" {
		t.Errorf("updated full text = %q, %v", text, err)
	}
	if _, err := st.ReadText(ctx, "doc-1", "One"); !errors.Is(err, ErrSectionNotFound) {
		t.Errorf("old section still readable: %v", err)
	}
	var idCount int
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM ids WHERE doc_id = ? AND id_value = 'CVE-2020-0001'`, "doc-1").Scan(&idCount); err != nil || idCount != 0 {
		t.Errorf("stale id row count = %d, err = %v", idCount, err)
	}
	if hits, err := st.SearchFTS(ctx, "alpha-only-searchable-keyword", 10); err != nil || len(hits) != 0 {
		t.Errorf("stale FTS term still hits: %+v, %v", hits, err)
	}
	if hits, err := st.SearchFTS(ctx, "newterm", 10); err != nil || len(hits) != 1 {
		t.Errorf("new FTS term miss: %+v, %v", hits, err)
	}
}

func TestBatchValidationFailures(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	good := docInput("ok-1", "Good", "good body")
	missingTitle := docInput("bad-1", "", "body")
	badIDs := docInput("bad-2", "Bad ids", "body")
	badIDs.IDs = json.RawMessage(`[1, 2, 3]`)
	dupSections := docInput("bad-3", "Dup sections", "body")
	dupSections.Sections = rawJSON(t, []Section{{Name: "A", Content: "x"}, {Name: "A", Content: "y"}})
	badMetadata := docInput("bad-4", "Bad metadata", "body")
	badMetadata.Metadata = json.RawMessage(`["not","an","object"]`)
	emptyFullText := docInput("bad-5", "Empty body", "   \n ")
	emptySectionContent := docInput("bad-6", "Empty section", "body")
	emptySectionContent.Sections = rawJSON(t, []Section{{Name: "A", Content: " "}})

	res, err := st.UpsertBatch(ctx, []DocumentInput{good, missingTitle, badIDs, dupSections, badMetadata, emptyFullText, emptySectionContent})
	if err != nil {
		t.Fatalf("UpsertBatch: %v", err)
	}
	if res.Succeeded != 1 || res.Failed != 6 || len(res.Errors) != 6 {
		t.Fatalf("result = %+v", res)
	}
	wantIndexes := []int{1, 2, 3, 4, 5, 6}
	for i, recErr := range res.Errors {
		if recErr.Index != wantIndexes[i] || recErr.Error == "" {
			t.Errorf("errors[%d] = %+v", i, recErr)
		}
	}
	if res.Errors[1].DocID != "bad-2" {
		t.Errorf("error doc_id = %q, want bad-2", res.Errors[1].DocID)
	}
	if n := countRows(t, st, "documents"); n != 1 {
		t.Errorf("documents count = %d, want 1", n)
	}
	var succeeded, failed int
	if err := st.readDB.QueryRow(`SELECT succeeded, failed FROM ingest_batches WHERE batch_id = ?`, res.Version.BatchID).Scan(&succeeded, &failed); err != nil {
		t.Fatalf("read batch: %v", err)
	}
	if succeeded != 1 || failed != 6 {
		t.Errorf("stored batch counts = %d/%d, want 1/6", succeeded, failed)
	}

	// Duplicate doc_id inside one batch: the second record wins.
	first := docInput("dup", "First", "first body")
	second := docInput("dup", "Second", "second body")
	res, err = st.UpsertBatch(ctx, []DocumentInput{first, second})
	if err != nil {
		t.Fatalf("duplicate upsert: %v", err)
	}
	if res.Succeeded != 2 || res.Failed != 0 || res.DocVersions["dup"] != 2 || res.Unchanged != 0 {
		t.Errorf("duplicate doc_id result = %+v", res)
	}
	if text, err := st.ReadText(ctx, "dup", ""); err != nil || text != "second body" {
		t.Errorf("duplicate doc_id final text = %q, %v", text, err)
	}
}

func TestDeleteCascadesAndRecordsBatch(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	in := docInput("del-1", "Delete me", "unique deletable keyword zzzdelete")
	in.IDs = rawJSON(t, []string{"CVE-2019-0001"})
	in.Sections = rawJSON(t, []Section{{Name: "S", Content: "section body"}})
	if _, err := st.UpsertBatch(ctx, []DocumentInput{in}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	keep := docInput("keep-1", "Keep me", "keep body")
	keep.IDs = rawJSON(t, []string{"CWE-79"})
	keep.Sections = rawJSON(t, []Section{{Name: "K", Content: "keep section"}})
	if _, err := st.UpsertBatch(ctx, []DocumentInput{keep}); err != nil {
		t.Fatalf("upsert keep: %v", err)
	}

	res, err := st.Delete(ctx, "del-1")
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if res.Succeeded != 1 || res.Failed != 0 || res.NotFound || res.Version.BatchID <= 0 {
		t.Errorf("delete result = %+v", res)
	}
	for _, table := range []string{"documents", "document_contents", "sections", "ids", "fts"} {
		if n := countRows(t, st, table); n != 1 {
			t.Errorf("%s rows after delete = %d, want 1 (only keep-1)", table, n)
		}
	}
	if _, err := st.GetDocument(ctx, "del-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted doc still readable: %v", err)
	}
	if _, err := st.ReadText(ctx, "del-1", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted doc text still readable: %v", err)
	}
	if hits, err := st.SearchFTS(ctx, "zzzdelete", 10); err != nil || len(hits) != 0 {
		t.Errorf("deleted doc still matches FTS: %+v, %v", hits, err)
	}
	if hits, err := st.SearchFTS(ctx, "keep", 10); err != nil || len(hits) != 1 || hits[0].DocID != "keep-1" {
		t.Errorf("kept doc not searchable: %+v, %v", hits, err)
	}

	// Deleting again reports NotFound but still records the operation.
	res, err = st.Delete(ctx, "del-1")
	if err != nil {
		t.Fatalf("second Delete: %v", err)
	}
	if res.Succeeded != 0 || res.NotFound != true {
		t.Errorf("second delete result = %+v", res)
	}

	var batches, deleteOps int
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM ingest_batches`).Scan(&batches); err != nil {
		t.Fatalf("count batches: %v", err)
	}
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM ingest_batches WHERE operation = 'delete'`).Scan(&deleteOps); err != nil {
		t.Fatalf("count delete batches: %v", err)
	}
	if batches != 4 || deleteOps != 2 {
		t.Errorf("batches = %d (delete %d), want 4 (delete 2)", batches, deleteOps)
	}

	// Re-creating a deleted doc starts again at version 1.
	if _, err := st.UpsertBatch(ctx, []DocumentInput{in}); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	doc, err := st.GetDocument(ctx, "del-1")
	if err != nil || doc.Version != 1 {
		t.Errorf("recreated doc = %+v, %v", doc, err)
	}
}

func TestSearchFTS(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	d1 := docInput("log4j", "Log4j RCE", "Apache Log4j2 remote code execution via JNDI lookup")
	d1.IDs = rawJSON(t, []string{"CVE-2021-44228", "CWE-502"})
	d2 := docInput("sqli", "SQL Injection", "union based injection in mysql queries; union select")
	d3 := docInput("cjk", "中文文档", "Log4j 远程代码执行 漏洞利用 payload")
	shortDoc := docInput("bm25-short", "Short", "alpha alpha alpha")
	longDoc := docInput("bm25-long", "Long", "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda")
	if _, err := st.UpsertBatch(ctx, []DocumentInput{d1, d2, d3, shortDoc, longDoc}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cases := []struct {
		name  string
		query string
		want  string // expected first hit doc_id, "" means no hits
	}{
		{"cve id phrase", "CVE-2021-44228", "log4j"},
		{"english terms", "remote code execution", "log4j"},
		{"punctuation around cve", "(CVE-2021-44228):", "log4j"},
		{"sql terms", "union injection", "sqli"},
		{"cjk phrase", "远程代码执行", "cjk"},
		{"fts operators are inert", `"foo" OR bar* NEAR(baz) -qux NOT quux:`, ""},
		{"punctuation only", "!!! ??? ---", ""},
		{"empty", "   ", ""},
		{"bm25 favours denser doc", "alpha", "bm25-short"},
	}
	for _, tc := range cases {
		hits, err := st.SearchFTS(ctx, tc.query, 10)
		if err != nil {
			t.Fatalf("%s: SearchFTS(%q): %v", tc.name, tc.query, err)
		}
		if tc.want == "" {
			if len(hits) != 0 {
				t.Errorf("%s: got hits %+v, want none", tc.name, hits)
			}
			continue
		}
		if len(hits) == 0 || hits[0].DocID != tc.want {
			t.Errorf("%s: first hit = %+v, want %s", tc.name, hits, tc.want)
		}
	}

	// Limit is honoured.
	hits, err := st.SearchFTS(ctx, "alpha OR log4j OR union OR remote", 2)
	if err != nil {
		t.Fatalf("limited search: %v", err)
	}
	if len(hits) != 2 {
		t.Errorf("limited search returned %d hits, want 2", len(hits))
	}
	// Ranks are bm25 scores (negative values, lower is better) in order.
	if hits[0].Rank > hits[1].Rank {
		t.Errorf("hits not ordered by bm25: %+v", hits)
	}
}

func TestSummaries(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	d1 := docInput("s1", "Doc One", "one body")
	d1.IDs = rawJSON(t, []string{"CVE-2022-0001"})
	d1.Sections = rawJSON(t, []Section{{Name: "First", Content: "a"}, {Name: "Second", Content: "b"}})
	d2 := docInput("s2", "Doc Two", "two body")
	if _, err := st.UpsertBatch(ctx, []DocumentInput{d1, d2}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, err := st.Summaries(ctx, []string{"s1", "s2", "missing"})
	if err != nil {
		t.Fatalf("Summaries: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("summaries len = %d, want 2", len(got))
	}
	s1 := got["s1"]
	if s1.Title != "Doc One" || s1.Kind != "doc" || s1.Source != "unit" || s1.Namespace != "test" {
		t.Errorf("s1 summary = %+v", s1)
	}
	if strings.Join(s1.IDs, ",") != "CVE-2022-0001" || strings.Join(s1.Sections, ",") != "First,Second" {
		t.Errorf("s1 ids/sections = %v / %v", s1.IDs, s1.Sections)
	}
	if s2 := got["s2"]; s2.Sections == nil || len(s2.Sections) != 0 || s2.IDs == nil || len(s2.IDs) != 0 {
		t.Errorf("s2 empty slices should be non-nil: %+v", s2)
	}
	empty, err := st.Summaries(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Errorf("Summaries(nil) = %v, %v", empty, err)
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	const seeds = 20
	seedDocs := make([]DocumentInput, 0, seeds)
	for i := 0; i < seeds; i++ {
		d := docInput(fmt.Sprintf("seed-%02d", i), fmt.Sprintf("Seed doc %d", i), fmt.Sprintf("concurrent access seed document token%d", i))
		d.Sections = rawJSON(t, []Section{{Name: "Body", Content: fmt.Sprintf("seed section %d", i)}})
		seedDocs = append(seedDocs, d)
	}
	if _, err := st.UpsertBatch(ctx, seedDocs); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := st.UpsertBatch(ctx, []DocumentInput{docInput("hot", "Hot doc", "hot seed concurrent")}); err != nil {
		t.Fatalf("hot seed: %v", err)
	}

	const writers, iters, readers = 4, 20, 8
	done := make(chan struct{})
	errCh := make(chan error, readers+writers)
	report := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	var readerWG sync.WaitGroup
	for r := 0; r < readers; r++ {
		readerWG.Add(1)
		go func(r int) {
			defer readerWG.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				id := fmt.Sprintf("seed-%02d", r%seeds)
				if _, err := st.SearchFTS(ctx, "concurrent seed", 5); err != nil {
					report(fmt.Errorf("reader %d fts: %w", r, err))
					return
				}
				if _, err := st.GetDocument(ctx, id); err != nil {
					report(fmt.Errorf("reader %d get: %w", r, err))
					return
				}
				if _, err := st.ReadText(ctx, id, "Body"); err != nil {
					report(fmt.Errorf("reader %d read section: %w", r, err))
					return
				}
				if _, err := st.ReadText(ctx, "hot", ""); err != nil {
					report(fmt.Errorf("reader %d read hot: %w", r, err))
					return
				}
				if _, err := st.Summaries(ctx, []string{"hot", "seed-00", "seed-01", "seed-02"}); err != nil {
					report(fmt.Errorf("reader %d summaries: %w", r, err))
					return
				}
			}
		}(r)
	}

	var writerWG sync.WaitGroup
	for w := 0; w < writers; w++ {
		writerWG.Add(1)
		go func(w int) {
			defer writerWG.Done()
			for i := 0; i < iters; i++ {
				docs := make([]DocumentInput, 0, 4)
				for j := 0; j < 3; j++ {
					id := fmt.Sprintf("w%d-doc%d-%d", w, i, j)
					d := docInput(id, "Concurrent "+id, fmt.Sprintf("concurrent write body %s alpha beta gamma", id))
					d.Sections = rawJSON(t, []Section{{Name: "Part", Content: "section " + id}})
					docs = append(docs, d)
				}
				docs = append(docs, docInput("hot", "Hot doc", fmt.Sprintf("hot update w%d-%d concurrent", w, i)))
				if _, err := st.UpsertBatch(ctx, docs); err != nil {
					report(fmt.Errorf("writer %d iter %d: %w", w, i, err))
					return
				}
				if (w+i)%5 == 0 {
					if _, err := st.Delete(ctx, fmt.Sprintf("w%d-doc%d-0", w, i)); err != nil {
						report(fmt.Errorf("writer %d delete: %w", w, err))
						return
					}
				}
			}
		}(w)
	}

	writerWG.Wait()
	close(done)
	readerWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent access error: %v", err)
	}

	created := writers * iters * 3
	deleted := 0
	for w := 0; w < writers; w++ {
		for i := 0; i < iters; i++ {
			if (w+i)%5 == 0 {
				deleted++
			}
		}
	}
	wantDocs := seeds + 1 + created - deleted
	for _, table := range []string{"documents", "document_contents", "fts"} {
		if n := countRows(t, st, table); n != wantDocs {
			t.Errorf("%s count = %d, want %d", table, n, wantDocs)
		}
	}
	if n := countRows(t, st, "sections"); n != seeds+created-deleted {
		t.Errorf("sections count = %d, want %d", n, seeds+created-deleted)
	}

	hot, err := st.GetDocument(ctx, "hot")
	if err != nil {
		t.Fatalf("load hot: %v", err)
	}
	if want := int64(1 + writers*iters); hot.Version != want {
		t.Errorf("hot version = %d, want %d (every write must bump exactly once)", hot.Version, want)
	}
	hotText, err := st.ReadText(ctx, "hot", "")
	if err != nil || !strings.HasPrefix(hotText, "hot update ") {
		t.Errorf("hot text = %q, %v", hotText, err)
	}
}

func TestConcurrentWritersSameDocument(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	const writers, iters = 4, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*iters)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				in := docInput("shared", "Shared", fmt.Sprintf("writer %d iteration %d distinct content", w, i))
				in.Sections = rawJSON(t, []Section{{Name: "S", Content: fmt.Sprintf("section %d-%d", w, i)}})
				in.IDs = rawJSON(t, []string{fmt.Sprintf("CVE-2023-%04d", w*100+i)})
				if _, err := st.UpsertBatch(ctx, []DocumentInput{in}); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent upsert: %v", err)
	}

	doc, err := st.GetDocument(ctx, "shared")
	if err != nil {
		t.Fatalf("GetDocument: %v", err)
	}
	if want := int64(writers * iters); doc.Version != want {
		t.Errorf("version = %d, want %d", doc.Version, want)
	}
	for _, table := range []string{"documents", "document_contents", "sections", "fts"} {
		if n := countRows(t, st, table); n != 1 {
			t.Errorf("%s count = %d, want 1", table, n)
		}
	}
	if n := countRows(t, st, "ids"); n != 1 {
		t.Errorf("ids count = %d, want 1 (old ids must be replaced)", n)
	}
}
