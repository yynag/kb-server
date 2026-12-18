package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// DocumentInput is one normalized record accepted by the admin ingestion API.
// RawMessage fields are validated per record, so one malformed document fails
// alone instead of rejecting the whole batch.
type DocumentInput struct {
	Namespace  string          `json:"namespace"`
	DocID      string          `json:"doc_id"`
	Kind       string          `json:"kind"`
	Title      string          `json:"title"`
	Source     string          `json:"source"`
	IDs        json.RawMessage `json:"ids"`
	Metadata   json.RawMessage `json:"metadata"`
	FullText   string          `json:"full_text"`
	Sections   json.RawMessage `json:"sections"`
	SearchText *string         `json:"search_text"`
}

// Section is one named, ordered view of a document.
type Section struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// RecordError describes one rejected record inside a batch.
type RecordError struct {
	Index int    `json:"index"`
	DocID string `json:"doc_id,omitempty"`
	Error string `json:"error"`
}

// BatchVersion identifies the ingestion batch that produced a response.
type BatchVersion struct {
	BatchID    int64  `json:"batch_id"`
	RecordedAt string `json:"recorded_at"`
}

// BatchResult is the response of an upsert batch.
type BatchResult struct {
	Succeeded   int              `json:"succeeded"`
	Failed      int              `json:"failed"`
	Unchanged   int              `json:"unchanged"`
	Errors      []RecordError    `json:"errors"`
	DocVersions map[string]int64 `json:"doc_versions"`
	Version     BatchVersion     `json:"version"`
}

// DeleteResult is the response of a document deletion.
type DeleteResult struct {
	Succeeded int           `json:"succeeded"`
	Failed    int           `json:"failed"`
	NotFound  bool          `json:"not_found"`
	Errors    []RecordError `json:"errors"`
	Version   BatchVersion  `json:"version"`
}

// Document is document metadata plus the names of its available sections.
type Document struct {
	DocID     string
	Namespace string
	Kind      string
	Title     string
	Source    string
	IDs       []string
	Version   int64
	Sections  []string
}

// FTSHit is one keyword-search match; lower Rank (bm25) is better.
type FTSHit struct {
	DocID string
	Rank  float64
}

// DocSummary is the metadata needed to build one search card.
type DocSummary struct {
	DocID     string
	Namespace string
	Kind      string
	Title     string
	Source    string
	IDs       []string
	Sections  []string
}

// ErrNotFound is returned when a document does not exist.
var ErrNotFound = errors.New("not found")

// ErrSectionNotFound is returned when the document exists but the requested
// section name does not.
var ErrSectionNotFound = errors.New("section not found")

// record is a validated, canonicalized document ready for storage.
type record struct {
	namespace  string
	docID      string
	kind       string
	title      string
	source     string
	ids        []string
	idRefs     []idRef
	metadata   string // canonical JSON object
	fullText   string
	sections   []Section
	searchText string
	hash       string
}

type idRef struct {
	typ   string
	value string
}

// UpsertBatch validates every input, then applies all valid records in one
// serialized write transaction. A record whose content hash equals the stored
// hash is left untouched (same version); a changed record gets version+1.
func (s *Store) UpsertBatch(ctx context.Context, inputs []DocumentInput) (*BatchResult, error) {
	type pending struct {
		rec record
	}
	valid := make([]pending, 0, len(inputs))
	failures := []RecordError{}
	for i, in := range inputs {
		rec, err := normalize(in)
		if err != nil {
			failures = append(failures, RecordError{Index: i, DocID: strings.TrimSpace(in.DocID), Error: err.Error()})
			continue
		}
		valid = append(valid, pending{rec: rec})
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin upsert batch: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	batchID, err := insertBatch(ctx, tx, "upsert", now)
	if err != nil {
		return nil, err
	}

	versions := make(map[string]int64, len(valid))
	unchanged := 0
	for _, p := range valid {
		version, same, err := upsertRecord(ctx, tx, p.rec, batchID, now)
		if err != nil {
			return nil, fmt.Errorf("upsert doc %q: %w", p.rec.docID, err)
		}
		versions[p.rec.docID] = version
		if same {
			unchanged++
		}
	}
	if err := finishBatch(ctx, tx, batchID, len(valid), len(failures), map[string]any{"unchanged": unchanged}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit upsert batch: %w", err)
	}

	return &BatchResult{
		Succeeded:   len(valid),
		Failed:      len(failures),
		Unchanged:   unchanged,
		Errors:      failures,
		DocVersions: versions,
		Version:     BatchVersion{BatchID: batchID, RecordedAt: now},
	}, nil
}

// Delete removes one document together with its content, sections, ids and
// FTS row, and records the operation as a new ingest batch. Deleting a missing
// doc_id is not an error: the result reports NotFound.
func (s *Store) Delete(ctx context.Context, docID string) (*DeleteResult, error) {
	docID = strings.TrimSpace(docID)
	if docID == "" {
		return nil, errors.New("doc_id is required")
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin delete: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	batchID, err := insertBatch(ctx, tx, "delete", now)
	if err != nil {
		return nil, err
	}
	res := &DeleteResult{
		Errors:  []RecordError{},
		Version: BatchVersion{BatchID: batchID, RecordedAt: now},
	}

	var rowid int64
	err = tx.QueryRowContext(ctx, `SELECT rowid FROM documents WHERE doc_id = ?`, docID).Scan(&rowid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res.NotFound = true
	case err != nil:
		return nil, fmt.Errorf("lookup document %q: %w", docID, err)
	default:
		if _, err := tx.ExecContext(ctx, `DELETE FROM fts WHERE rowid = ?`, rowid); err != nil {
			return nil, fmt.Errorf("delete fts row for %q: %w", docID, err)
		}
		// document_contents, sections and ids are removed by ON DELETE CASCADE.
		if _, err := tx.ExecContext(ctx, `DELETE FROM documents WHERE doc_id = ?`, docID); err != nil {
			return nil, fmt.Errorf("delete document %q: %w", docID, err)
		}
		res.Succeeded = 1
	}
	if err := finishBatch(ctx, tx, batchID, res.Succeeded, 0, map[string]any{"doc_id": docID, "not_found": res.NotFound}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit delete: %w", err)
	}
	return res, nil
}

// GetDocument returns metadata and available section names for docID.
func (s *Store) GetDocument(ctx context.Context, docID string) (*Document, error) {
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read tx: %w", err)
	}
	defer tx.Rollback()

	doc := &Document{}
	var idsJSON string
	err = tx.QueryRowContext(ctx,
		`SELECT doc_id, namespace, kind, title, source, ids_json, version FROM documents WHERE doc_id = ?`, docID).
		Scan(&doc.DocID, &doc.Namespace, &doc.Kind, &doc.Title, &doc.Source, &idsJSON, &doc.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("document %q: %w", docID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("load document %q: %w", docID, err)
	}
	if err := json.Unmarshal([]byte(idsJSON), &doc.IDs); err != nil {
		return nil, fmt.Errorf("decode ids for %q: %w", docID, err)
	}
	if doc.IDs == nil {
		doc.IDs = []string{}
	}

	rows, err := tx.QueryContext(ctx, `SELECT name FROM sections WHERE doc_id = ? ORDER BY ordinal`, docID)
	if err != nil {
		return nil, fmt.Errorf("load sections for %q: %w", docID, err)
	}
	defer rows.Close()
	doc.Sections = []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan section name: %w", err)
		}
		doc.Sections = append(doc.Sections, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate section names: %w", err)
	}
	return doc, nil
}

// ReadText returns the complete stored text: the whole document when section
// is empty, otherwise the named section's content. Nothing is truncated here.
func (s *Store) ReadText(ctx context.Context, docID, section string) (string, error) {
	var row *sql.Row
	if section == "" {
		row = s.readDB.QueryRowContext(ctx, `SELECT full_text FROM document_contents WHERE doc_id = ?`, docID)
	} else {
		row = s.readDB.QueryRowContext(ctx, `SELECT content FROM sections WHERE doc_id = ? AND name = ?`, docID, section)
	}
	var text string
	if err := row.Scan(&text); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if section == "" {
				return "", fmt.Errorf("document %q: %w", docID, ErrNotFound)
			}
			return "", fmt.Errorf("section %q of document %q: %w", section, docID, ErrSectionNotFound)
		}
		return "", fmt.Errorf("read text for %q: %w", docID, err)
	}
	return text, nil
}

// SearchFTS runs a keyword query against the FTS5 index. User input is reduced
// to quoted terms joined with OR, so FTS5 operators cannot be injected.
func (s *Store) SearchFTS(ctx context.Context, query string, limit int) ([]FTSHit, error) {
	expr := ftsQuery(query)
	if expr == "" || limit <= 0 {
		return []FTSHit{}, nil
	}
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT d.doc_id, bm25(fts) AS rank
		   FROM fts JOIN documents d ON d.rowid = fts.rowid
		  WHERE fts MATCH ?
		  ORDER BY rank
		  LIMIT ?`, expr, limit)
	if err != nil {
		return nil, fmt.Errorf("fts search: %w", err)
	}
	defer rows.Close()

	hits := []FTSHit{}
	for rows.Next() {
		var h FTSHit
		if err := rows.Scan(&h.DocID, &h.Rank); err != nil {
			return nil, fmt.Errorf("scan fts hit: %w", err)
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate fts hits: %w", err)
	}
	return hits, nil
}

// IDMatch is one document matched by an external identifier (CVE/CWE/...).
type IDMatch struct {
	DocID string
	Kind  string
}

// SearchIDs returns documents whose ids row matches one of the given values.
// Ordering is left to the caller; duplicate doc_ids are collapsed.
func (s *Store) SearchIDs(ctx context.Context, values []string) ([]IDMatch, error) {
	if len(values) == 0 {
		return []IDMatch{}, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(values)), ",")
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = v
	}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin id search tx: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx,
		`SELECT i.doc_id, d.kind
		   FROM ids i JOIN documents d ON d.doc_id = i.doc_id
		  WHERE i.id_value IN (`+placeholders+`)
		  GROUP BY i.doc_id, d.kind`, args...)
	if err != nil {
		return nil, fmt.Errorf("search ids: %w", err)
	}
	defer rows.Close()
	out := []IDMatch{}
	for rows.Next() {
		var m IDMatch
		if err := rows.Scan(&m.DocID, &m.Kind); err != nil {
			return nil, fmt.Errorf("scan id match: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate id matches: %w", err)
	}
	return out, nil
}

// SearchDocIDFragments returns documents whose doc_id contains substr,
// ordered by doc_id. It backs path-fragment queries such as "cves/2021"
// against nuclei template doc ids. LIKE wildcards in substr are escaped.
func (s *Store) SearchDocIDFragments(ctx context.Context, substr string, limit int) ([]IDMatch, error) {
	if substr == "" || limit <= 0 {
		return []IDMatch{}, nil
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(substr)
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT doc_id, kind FROM documents WHERE doc_id LIKE ? ESCAPE '\' ORDER BY doc_id LIMIT ?`,
		"%"+escaped+"%", limit)
	if err != nil {
		return nil, fmt.Errorf("search doc_id fragments: %w", err)
	}
	defer rows.Close()
	out := []IDMatch{}
	for rows.Next() {
		var m IDMatch
		if err := rows.Scan(&m.DocID, &m.Kind); err != nil {
			return nil, fmt.Errorf("scan doc_id fragment: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate doc_id fragments: %w", err)
	}
	return out, nil
}

// Summaries loads card metadata and section names for the given doc_ids in one
// read snapshot. Unknown doc_ids are simply absent from the result map.
func (s *Store) Summaries(ctx context.Context, docIDs []string) (map[string]DocSummary, error) {
	out := make(map[string]DocSummary, len(docIDs))
	if len(docIDs) == 0 {
		return out, nil
	}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin summaries tx: %w", err)
	}
	defer tx.Rollback()

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(docIDs)), ",")
	args := make([]any, len(docIDs))
	for i, id := range docIDs {
		args[i] = id
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT doc_id, namespace, kind, title, source, ids_json FROM documents WHERE doc_id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("load summaries: %w", err)
	}
	for rows.Next() {
		var d DocSummary
		var idsJSON string
		if err := rows.Scan(&d.DocID, &d.Namespace, &d.Kind, &d.Title, &d.Source, &idsJSON); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan summary: %w", err)
		}
		if err := json.Unmarshal([]byte(idsJSON), &d.IDs); err != nil {
			rows.Close()
			return nil, fmt.Errorf("decode ids for %q: %w", d.DocID, err)
		}
		if d.IDs == nil {
			d.IDs = []string{}
		}
		d.Sections = []string{}
		out[d.DocID] = d
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate summaries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close summaries: %w", err)
	}

	srows, err := tx.QueryContext(ctx,
		`SELECT doc_id, name FROM sections WHERE doc_id IN (`+placeholders+`) ORDER BY doc_id, ordinal`, args...)
	if err != nil {
		return nil, fmt.Errorf("load section names: %w", err)
	}
	defer srows.Close()
	for srows.Next() {
		var docID, name string
		if err := srows.Scan(&docID, &name); err != nil {
			return nil, fmt.Errorf("scan section name: %w", err)
		}
		if d, ok := out[docID]; ok {
			d.Sections = append(d.Sections, name)
			out[docID] = d
		}
	}
	if err := srows.Err(); err != nil {
		return nil, fmt.Errorf("iterate section names: %w", err)
	}
	return out, nil
}

// upsertRecord writes one validated record inside the caller's transaction.
// It returns the resulting document version and whether the record was
// byte-identical to the stored one (in which case nothing was written).
func upsertRecord(ctx context.Context, tx *sql.Tx, rec record, batchID int64, now string) (int64, bool, error) {
	idsJSON, err := json.Marshal(rec.ids)
	if err != nil {
		return 0, false, fmt.Errorf("encode ids: %w", err)
	}

	var rowid, oldVersion int64
	var oldHash string
	err = tx.QueryRowContext(ctx, `SELECT rowid, version, content_hash FROM documents WHERE doc_id = ?`, rec.docID).
		Scan(&rowid, &oldVersion, &oldHash)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx,
			`INSERT INTO documents(doc_id, namespace, kind, title, source, ids_json, metadata_json, content_hash, version, batch_id, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
			rec.docID, rec.namespace, rec.kind, rec.title, rec.source, string(idsJSON), rec.metadata, rec.hash, batchID, now, now)
		if err != nil {
			return 0, false, err
		}
		rowid, err = res.LastInsertId()
		if err != nil {
			return 0, false, fmt.Errorf("read documents rowid: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO document_contents(doc_id, full_text) VALUES(?, ?)`, rec.docID, rec.fullText); err != nil {
			return 0, false, err
		}
		if err := replaceSections(ctx, tx, rec); err != nil {
			return 0, false, err
		}
		if err := replaceIDs(ctx, tx, rec); err != nil {
			return 0, false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO fts(rowid, search_text) VALUES(?, ?)`, rowid, rec.searchText); err != nil {
			return 0, false, err
		}
		return 1, false, nil
	case err != nil:
		return 0, false, err
	case oldHash == rec.hash:
		return oldVersion, true, nil
	}

	version := oldVersion + 1
	if _, err := tx.ExecContext(ctx,
		`UPDATE documents SET namespace = ?, kind = ?, title = ?, source = ?, ids_json = ?, metadata_json = ?, content_hash = ?, version = ?, batch_id = ?, updated_at = ? WHERE doc_id = ?`,
		rec.namespace, rec.kind, rec.title, rec.source, string(idsJSON), rec.metadata, rec.hash, version, batchID, now, rec.docID); err != nil {
		return 0, false, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO document_contents(doc_id, full_text) VALUES(?, ?) ON CONFLICT(doc_id) DO UPDATE SET full_text = excluded.full_text`,
		rec.docID, rec.fullText); err != nil {
		return 0, false, err
	}
	if err := replaceSections(ctx, tx, rec); err != nil {
		return 0, false, err
	}
	if err := replaceIDs(ctx, tx, rec); err != nil {
		return 0, false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE fts SET search_text = ? WHERE rowid = ?`, rec.searchText, rowid)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if n == 0 {
		// Self-heal if the FTS row was ever missing.
		if _, err := tx.ExecContext(ctx, `INSERT INTO fts(rowid, search_text) VALUES(?, ?)`, rowid, rec.searchText); err != nil {
			return 0, false, err
		}
	}
	return version, false, nil
}

func replaceSections(ctx context.Context, tx *sql.Tx, rec record) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sections WHERE doc_id = ?`, rec.docID); err != nil {
		return err
	}
	for i, sec := range rec.sections {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sections(doc_id, ordinal, name, content) VALUES(?, ?, ?, ?)`,
			rec.docID, i, sec.Name, sec.Content); err != nil {
			return err
		}
	}
	return nil
}

func replaceIDs(ctx context.Context, tx *sql.Tx, rec record) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ids WHERE doc_id = ?`, rec.docID); err != nil {
		return err
	}
	for _, ref := range rec.idRefs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO ids(doc_id, id_type, id_value) VALUES(?, ?, ?)`,
			rec.docID, ref.typ, ref.value); err != nil {
			return err
		}
	}
	return nil
}

func insertBatch(ctx context.Context, tx *sql.Tx, operation, now string) (int64, error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO ingest_batches(operation, succeeded, failed, detail_json, created_at) VALUES(?, 0, 0, '{}', ?)`,
		operation, now)
	if err != nil {
		return 0, fmt.Errorf("insert ingest batch: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read ingest batch id: %w", err)
	}
	return id, nil
}

func finishBatch(ctx context.Context, tx *sql.Tx, batchID int64, succeeded, failed int, detail map[string]any) error {
	raw, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("encode batch detail: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE ingest_batches SET succeeded = ?, failed = ?, detail_json = ? WHERE batch_id = ?`,
		succeeded, failed, string(raw), batchID); err != nil {
		return fmt.Errorf("update ingest batch: %w", err)
	}
	return nil
}

// normalize validates one input record and derives its canonical form and hash.
func normalize(in DocumentInput) (record, error) {
	rec := record{
		namespace: strings.TrimSpace(in.Namespace),
		docID:     strings.TrimSpace(in.DocID),
		kind:      strings.TrimSpace(in.Kind),
		title:     strings.TrimSpace(in.Title),
		source:    strings.TrimSpace(in.Source),
		fullText:  in.FullText,
	}
	switch {
	case rec.namespace == "":
		return record{}, errors.New("namespace is required")
	case rec.docID == "":
		return record{}, errors.New("doc_id is required")
	case rec.kind == "":
		return record{}, errors.New("kind is required")
	case rec.title == "":
		return record{}, errors.New("title is required")
	case strings.TrimSpace(in.FullText) == "":
		return record{}, errors.New("full_text is required")
	}

	ids, err := parseIDs(in.IDs)
	if err != nil {
		return record{}, err
	}
	// ids are a set: sorting makes the stored form, hash and index independent
	// of the order the ingestion program listed them in.
	sort.Strings(ids)
	rec.ids = ids
	for _, v := range ids {
		rec.idRefs = append(rec.idRefs, idRef{typ: classifyID(v), value: v})
	}

	metadata, err := parseMetadata(in.Metadata)
	if err != nil {
		return record{}, err
	}
	rec.metadata = metadata

	sections, err := parseSections(in.Sections)
	if err != nil {
		return record{}, err
	}
	rec.sections = sections

	if in.SearchText != nil && strings.TrimSpace(*in.SearchText) != "" {
		rec.searchText = *in.SearchText
	} else {
		rec.searchText = defaultSearchText(rec.title, rec.ids, rec.fullText)
	}

	hash, err := contentHash(rec)
	if err != nil {
		return record{}, err
	}
	rec.hash = hash
	return rec, nil
}

func parseIDs(raw json.RawMessage) ([]string, error) {
	if isEmptyJSON(raw) {
		return []string{}, nil
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, fmt.Errorf("ids must be an array of strings: %w", err)
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errors.New("ids must not contain empty values")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func parseMetadata(raw json.RawMessage) (string, error) {
	if isEmptyJSON(raw) {
		return "{}", nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("metadata must be valid JSON: %w", err)
	}
	if _, ok := v.(map[string]any); !ok {
		return "", errors.New("metadata must be a JSON object")
	}
	// encoding/json sorts map keys, so re-marshaling yields a canonical form
	// that is stable across requests and therefore safe to hash.
	canonical, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("encode metadata: %w", err)
	}
	return string(canonical), nil
}

func parseSections(raw json.RawMessage) ([]Section, error) {
	if isEmptyJSON(raw) {
		return []Section{}, nil
	}
	var sections []Section
	if err := json.Unmarshal(raw, &sections); err != nil {
		return nil, fmt.Errorf("sections must be an array of {name, content}: %w", err)
	}
	if sections == nil {
		return []Section{}, nil
	}
	seen := make(map[string]bool, len(sections))
	for i := range sections {
		sections[i].Name = strings.TrimSpace(sections[i].Name)
		if sections[i].Name == "" {
			return nil, fmt.Errorf("sections[%d].name is required", i)
		}
		if strings.TrimSpace(sections[i].Content) == "" {
			return nil, fmt.Errorf("sections[%d].content is required", i)
		}
		if seen[sections[i].Name] {
			return nil, fmt.Errorf("duplicate section name %q", sections[i].Name)
		}
		seen[sections[i].Name] = true
	}
	return sections, nil
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

var (
	cveIDRe  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cweIDRe  = regexp.MustCompile(`^CWE-\d+$`)
	ghsaIDRe = regexp.MustCompile(`^GHSA(-[0-9A-Z]{4}){3}$`)
)

// classifyID tags common vulnerability identifiers while keeping ids generic:
// unknown formats are stored with an empty id_type.
func classifyID(value string) string {
	upper := strings.ToUpper(value)
	switch {
	case cveIDRe.MatchString(upper):
		return "cve"
	case cweIDRe.MatchString(upper):
		return "cwe"
	case ghsaIDRe.MatchString(upper):
		return "ghsa"
	default:
		return ""
	}
}

// defaultSearchText builds the FTS payload when a record does not supply
// search_text: title, ids and the full text, so keyword search still covers
// the document.
func defaultSearchText(title string, ids []string, fullText string) string {
	var b strings.Builder
	b.WriteString(title)
	if len(ids) > 0 {
		b.WriteByte('\n')
		b.WriteString(strings.Join(ids, " "))
	}
	b.WriteByte('\n')
	b.WriteString(fullText)
	return b.String()
}

// contentHash hashes every content-bearing field of the normalized record.
func contentHash(r record) (string, error) {
	payload := struct {
		Namespace  string    `json:"namespace"`
		DocID      string    `json:"doc_id"`
		Kind       string    `json:"kind"`
		Title      string    `json:"title"`
		Source     string    `json:"source"`
		IDs        []string  `json:"ids"`
		Metadata   string    `json:"metadata"`
		FullText   string    `json:"full_text"`
		Sections   []Section `json:"sections"`
		SearchText string    `json:"search_text"`
	}{
		Namespace:  r.namespace,
		DocID:      r.docID,
		Kind:       r.kind,
		Title:      r.title,
		Source:     r.source,
		IDs:        r.ids,
		Metadata:   r.metadata,
		FullText:   r.fullText,
		Sections:   r.sections,
		SearchText: r.searchText,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("hash document: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

const maxFTSTerms = 30

// ftsQuery converts free-form input into a safe FTS5 MATCH expression:
// whitespace-separated chunks are trimmed to letters/digits plus inner
// separators and each becomes a quoted FTS5 phrase; phrases are OR-ed for
// recall (bm25 still ranks documents matching more terms higher).
func ftsQuery(query string) string {
	fields := strings.Fields(query)
	terms := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		term := cleanFTSTerm(field)
		if term == "" {
			continue
		}
		key := strings.ToLower(term)
		if seen[key] {
			continue
		}
		seen[key] = true
		terms = append(terms, `"`+strings.ReplaceAll(term, `"`, `""`)+`"`)
		if len(terms) == maxFTSTerms {
			break
		}
	}
	return strings.Join(terms, " OR ")
}

func cleanFTSTerm(field string) string {
	runes := []rune(field)
	start, end := 0, len(runes)
	for start < end && !unicode.IsLetter(runes[start]) && !unicode.IsDigit(runes[start]) {
		start++
	}
	for end > start && !unicode.IsLetter(runes[end-1]) && !unicode.IsDigit(runes[end-1]) {
		end--
	}
	var b strings.Builder
	for _, r := range runes[start:end] {
		// Control characters and double quotes (which would terminate the FTS5
		// phrase) carry no search value inside a term.
		if unicode.IsControl(r) || r == '"' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
