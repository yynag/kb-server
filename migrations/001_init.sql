-- 001_init.sql: generic knowledge-base schema (SQLite).
-- Executed by internal/store's migration runner inside one write transaction.
-- Connection pragmas (WAL, foreign_keys, busy_timeout, synchronous) are set in
-- the DSN by internal/store, not here.

-- Document metadata, content hash and per-document version.
CREATE TABLE IF NOT EXISTS documents (
    doc_id        TEXT PRIMARY KEY,
    namespace     TEXT NOT NULL,
    kind          TEXT NOT NULL,
    title         TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT '',
    ids_json      TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    content_hash  TEXT NOT NULL,
    version       INTEGER NOT NULL DEFAULT 1,
    batch_id      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_documents_namespace ON documents(namespace);

-- Complete original text, never truncated.
CREATE TABLE IF NOT EXISTS document_contents (
    doc_id    TEXT PRIMARY KEY REFERENCES documents(doc_id) ON DELETE CASCADE,
    full_text TEXT NOT NULL
);

-- Named, ordered sections of a document (names unique per document).
CREATE TABLE IF NOT EXISTS sections (
    doc_id  TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    name    TEXT NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY (doc_id, ordinal),
    UNIQUE (doc_id, name)
);

-- Generic identifier index (CVE / CWE / GHSA / any other external id).
CREATE TABLE IF NOT EXISTS ids (
    doc_id   TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    id_type  TEXT NOT NULL DEFAULT '',
    id_value TEXT NOT NULL,
    PRIMARY KEY (doc_id, id_type, id_value)
);

CREATE INDEX IF NOT EXISTS idx_ids_type_value ON ids(id_type, id_value);

-- FTS5 index holding only searchable text. Its rowid mirrors documents.rowid,
-- which lets updates and deletes address rows directly.
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(
    search_text,
    tokenize = 'unicode61 remove_diacritics 2'
);

-- Ingestion / deletion version history: one row per admin API operation.
CREATE TABLE IF NOT EXISTS ingest_batches (
    batch_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    operation   TEXT NOT NULL,
    succeeded   INTEGER NOT NULL DEFAULT 0,
    failed      INTEGER NOT NULL DEFAULT 0,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);
